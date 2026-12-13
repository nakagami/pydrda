##############################################################################
# The MIT License (MIT)
#
# Copyright (c) 2016-2026 Hajime Nakagami<nakagami@gmail.com>
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.
##############################################################################
import io
import binascii
import platform
import locale
import collections
from typing import Any

from drda import codepoint as cp
from drda import consts
from drda import ddm
from drda import secmec9
from drda import utils
from drda.connection import Connection, _replace_binary_params
from drda.aio.cursor import AsyncCursor
from drda.aio.stream import AsyncSocketStream


async def _read_dss(stream):
    "Read one DSS packet from async stream"
    b = await stream.recv(6)

    if len(b) != 6 or b[2] != 0xD0:
        raise ConnectionError(f"invalid DSS packet from socket:{binascii.hexlify(b).decode('utf-8')}")

    dss_ln = int.from_bytes(b[:2], byteorder='big')
    dss_type = b[3] & 0b1111
    chained = b[3] & 0b01000000
    correlation_id = int.from_bytes(b[4:6],  byteorder='big')
    if dss_ln & 0x8000 and dss_ln != 0xFFFF:
        raise ConnectionError("invalid DSS length")
    obj_ln_bytes = await stream.recv(2)
    code_point_bytes = await stream.recv(2)
    if len(obj_ln_bytes) != 2 or len(code_point_bytes) != 2:
        raise ConnectionError("truncated DSS object header")
    obj_ln = int.from_bytes(obj_ln_bytes, byteorder='big')
    code_point = int.from_bytes(code_point_bytes, byteorder='big')
    more_data = False

    if dss_ln == 0xFFFF:
        # Continued DSS segments are 32767 bytes; only the first segment
        # contains the object-length and code-point fields.
        obj_parts = []
        first = await stream.recv(32757)
        if len(first) != 32757:
            raise ConnectionError("truncated DSS continuation segment")
        obj_parts.append(first)
        while True:
            next_ln_bytes = await stream.recv(2)
            if len(next_ln_bytes) != 2:
                raise ConnectionError("truncated DSS continuation length")
            next_ln = int.from_bytes(next_ln_bytes, byteorder='big')
            continued = next_ln & 0x8000
            segment_ln = next_ln & 0x7FFF
            if segment_ln < 2:
                raise ConnectionError("invalid DSS continuation length")
            if continued and next_ln != 0xFFFF:
                raise ConnectionError("invalid DSS continuation length")
            segment = await stream.recv(segment_ln - 2)
            if len(segment) != segment_ln - 2:
                raise ConnectionError("truncated DSS continuation segment")
            obj_parts.append(segment)
            if not continued:
                more_data = code_point == cp.QRYDTA and segment_ln == 0x7FFE
                break
        obj = b''.join(obj_parts)
        if obj_ln == 0x8008:
            # Extended-length Layer-B objects include a four-byte payload length.
            if len(obj) < 4:
                raise ConnectionError("truncated DSS extended length")
            extended_length = int.from_bytes(obj[:4], byteorder='big')
            obj = obj[4:]
            if len(obj) != extended_length:
                raise ConnectionError("invalid extended DSS object length")
        elif obj_ln == 0x8004:
            pass
        elif obj_ln & 0x8000:
            raise ConnectionError("invalid DSS object length marker")
        elif obj_ln < 4 or obj_ln != len(obj) + 4:
            raise ConnectionError("invalid DSS object length")
    else:
        obj = await stream.recv(dss_ln - 10)
        if len(obj) != dss_ln - 10:
            raise ConnectionError("invalid DSS packet from socket")
        if obj_ln == 0x8008:
            if len(obj) < 4:
                raise ConnectionError("truncated DSS extended length")
            extended_length = int.from_bytes(obj[:4], byteorder='big')
            obj = obj[4:]
            if len(obj) != extended_length:
                raise ConnectionError("invalid extended DSS object length")
        elif obj_ln != 0x8004 and obj_ln & 0x8000:
            raise ConnectionError("invalid DSS object length marker")
        elif not obj_ln & 0x8000 and obj_ln != dss_ln - 6:
            raise ConnectionError("invalid DSS object length")

    return dss_type, chained, correlation_id, code_point, obj, more_data


async def _write_request_dss(stream, o, cur_id, next_dss_has_same_id, last_packet):
    "Write request DSS packets to async stream"
    code_point = int.from_bytes(o[2:4], byteorder='big')
    if code_point in (cp.SQLSTT, cp.SQLATTR, cp.SQLDTA, cp.EXTDTA):
        flag = 3    # DSS object
    else:
        flag = 1    # DSS request
    if not last_packet:
        flag |= 0b01000000
    if next_dss_has_same_id:
        next_id = cur_id
        flag |= 0b00010000
    else:
        next_id = cur_id + 1
    b = (len(o)+6).to_bytes(2, byteorder='big')
    b += bytes([0xD0, flag])
    b += cur_id.to_bytes(2, byteorder='big')
    b += o
    await stream.send(b)
    return next_id


class AsyncConnection(Connection):
    async def _parse_response(self, continue_on_sqldard_only=False):
        results = collections.deque()
        params_description = None
        description = None
        err = qrydsc = None
        chained = True
        err_msg = None

        more_data = False
        need_cntqry = False  # set by OPNQRYRM; survives subsequent read_dss calls
        qryinsid = 0         # query instance ID from OPNQRYRM, needed for CNTQRY on LOB queries
        cntqry_cur_id = 1    # correlation ID to use for CNTQRY (matches the OPNQRY request)
        extdta_list = []     # accumulate EXTDTA objects for LOB columns
        qrydta = bytearray()
        qrydta_more_data = False
        while True:
            while chained:
                dss_type, chained, correlation_id, code_point, obj, more_data = await _read_dss(self.sock)
                if code_point == cp.SQLERRRM:
                    err_msg = ddm.parse_reply(obj).get(cp.SRVDGN)
                elif code_point == cp.SQLCARD:
                    if err is None:
                        err, _ = ddm.parse_sqlcard(obj, self.encoding, self.endian)
                elif code_point == cp.SQLDARD:
                    if obj[0] == 0xFF:
                        err, params_description = ddm.parse_sqldard(
                            obj, 'utf-8', self.endian
                        )
                    elif description is None:
                        # First SQLDARD (obj[0]=0x00): result column descriptions
                        err, description = ddm.parse_sqldard(
                            obj, 'utf-8', self.endian
                        )
                elif code_point == cp.OPNQRYRM:
                    cntqry_cur_id = correlation_id  # must match the OPNQRY request's ID
                    qryinsid_bytes = ddm.parse_reply(obj).get(cp.QRYINSID, bytes(8))
                    qryinsid = int.from_bytes(qryinsid_bytes, 'big')
                    # Db2 always requires CNTQRY after OPNQRYRM.
                    need_cntqry = True
                elif code_point in (cp.ENDQRYRM, cp.ENDUOWRM):
                    more_data = False
                    qrydta_more_data = False
                    need_cntqry = False
                elif code_point == cp.EXTDTA:
                    extdta_list.append(obj)
                elif code_point == cp.QRYDSC:
                    ln = obj[0]
                    b = obj[1:ln]
                    assert b[:2] == b'\x76\xd0'
                    b = b[2:]
                    # [(DRDA_TYPE_xxxx, size_binary), ...]
                    qrydsc = [(c[0], c[1:]) for c in [b[i:i+3] for i in range(0, len(b), 3)]]
                elif code_point == cp.QRYDTA:
                    qrydta += obj
                    qrydta_more_data = more_data

            if qrydta and not qrydta_more_data:
                stream = io.BytesIO(qrydta)
                while b := utils.read_from_stream(stream, 2):
                    if b[0] != 0xff:
                        break
                    r = []
                    for t, ps in qrydsc:
                        v = utils.read_field(t, ps, stream, self.endian)
                        r.append(v)
                    results.append(tuple(r))
                qrydta.clear()

            if qrydta_more_data:
                cntqry_pkt = ddm.packCNTQRY(
                    self.pkgid, self.pkgcnstkn, self.pkgsn,
                    self.database, self.qryblksz,
                    qryinsid=qryinsid,
                )
                await _write_request_dss(
                    self.sock, cntqry_pkt, cntqry_cur_id, False, True
                )
                qrydta_more_data = False
                chained = True
            elif need_cntqry:
                cntqry_pkt = ddm.packCNTQRY(
                    self.pkgid, self.pkgcnstkn, self.pkgsn, self.database, self.qryblksz,
                    qryinsid=qryinsid,
                )
                await _write_request_dss(self.sock, cntqry_pkt, cntqry_cur_id, False, True)
                chained = True  # must read the CNTQRY response
            elif continue_on_sqldard_only and description is not None and qrydsc is None:
                # The server sent SQLDARD(s) in chain 1 as the prepare response,
                # and is already sending chain 2 (OPNQRYRM+QRYDSC) for the OPNQRY we
                # included in the same request.  Keep reading without sending anything.
                chained = True
            else:
                break

        if qrydsc and results:
            _inline_lob_types = (
                utils.DRDA_TYPE_LOBBYTES, utils.DRDA_TYPE_NLOBBYTES,
                utils.DRDA_TYPE_LOBCSBCS, utils.DRDA_TYPE_NLOBCSBCS,
            )
            _lob_locator_types = (
                utils.DRDA_TYPE_LOBLOC, utils.DRDA_TYPE_NLOBLOC,
                utils.DRDA_TYPE_CLOBLOC, utils.DRDA_TYPE_NCLOBLOC,
                utils.DRDA_TYPE_DBCSCLOBLOC, utils.DRDA_TYPE_NDBCSCLOBLOC,
            )
            _clob_types = (
                utils.DRDA_TYPE_CLOBLOC, utils.DRDA_TYPE_NCLOBLOC,
                utils.DRDA_TYPE_DBCSCLOBLOC, utils.DRDA_TYPE_NDBCSCLOBLOC,
                utils.DRDA_TYPE_LOBCSBCS, utils.DRDA_TYPE_NLOBCSBCS,
            )
            _nullable_lob_types = (
                utils.DRDA_TYPE_NLOBBYTES, utils.DRDA_TYPE_NLOBCSBCS,
                utils.DRDA_TYPE_NLOBLOC, utils.DRDA_TYPE_NCLOBLOC,
                utils.DRDA_TYPE_NDBCSCLOBLOC,
            )
            _dbcs_clob_types = (
                utils.DRDA_TYPE_DBCSCLOBLOC, utils.DRDA_TYPE_NDBCSCLOBLOC,
            )
            lob_col_indices = [
                i for i, (t, _) in enumerate(qrydsc)
                if t in _inline_lob_types or t in _lob_locator_types
            ]
            extdta_idx = 0
            for row_idx in range(len(results)):
                row = list(results[row_idx])
                for col_idx in lob_col_indices:
                    value = row[col_idx]
                    if value is None:
                        continue
                    placeholder = isinstance(value, utils._LobPlaceholder)
                    if qrydsc[col_idx][0] in _lob_locator_types:
                        locator = int.from_bytes(value, byteorder=self.endian)
                        if locator == 0:
                            row[col_idx] = (
                                '' if qrydsc[col_idx][0] in _clob_types else b''
                            )
                            continue
                        if locator not in utils.LOB_BY_VALUE_MARKERS:
                            continue
                    if placeholder and value.length == 0:
                        row[col_idx] = '' if qrydsc[col_idx][0] in _clob_types else b''
                        continue
                    if extdta_idx >= len(extdta_list):
                        raise ConnectionError("missing EXTDTA for LOB column")
                    data = extdta_list[extdta_idx]
                    if qrydsc[col_idx][0] in _nullable_lob_types:
                        data = data[1:]
                    if qrydsc[col_idx][0] in _clob_types:
                        if qrydsc[col_idx][0] in _dbcs_clob_types:
                            data = data.decode('utf-16-be')
                        elif qrydsc[col_idx][0] in (
                            utils.DRDA_TYPE_CLOBLOC,
                            utils.DRDA_TYPE_NCLOBLOC,
                        ) or qrydsc[col_idx][0] in _inline_lob_types:
                            data = data.decode('utf-8')
                    row[col_idx] = data
                    extdta_idx += 1
                results[row_idx] = tuple(row)

        if err:
            raise err
        return results, description, params_description

    async def _parse_accsecrd(self):
        secmec = sectkn = None
        chained = True
        while chained:
            dss_type, chained, correlation_id, code_point, obj, more_data = await _read_dss(self.sock)
            if code_point == cp.ACCSECRD:
                while len(obj):
                    ln = int.from_bytes(obj[:2], byteorder='big')
                    sub_cp = int.from_bytes(obj[2:4], byteorder='big')
                    v = obj[4:ln]
                    obj = obj[ln:]
                    if sub_cp == cp.SECMEC:
                        secmec = int.from_bytes(v[:2], byteorder='big')
                    elif sub_cp == cp.SECTKN:
                        sectkn = v
            elif code_point == cp.RDBNFNRM:
                from drda import DatabaseError
                raise DatabaseError(0, 0, "database not found")

        return secmec, sectkn

    def __init__(
        self,
        host: str,
        database: str,
        port: int = 50000,
        user: str | None = None,
        password: str | None = None,
        use_ssl: bool = False,
        ssl_client_cert_path: str | None = None,
        timeout: float | None = None
    ) -> None:
        self.host = host
        self.database = (database + ' ' * 18)[:18]
        self.port = port
        self.user = user
        self.password = password

        self.use_ssl = use_ssl
        self.ssl_client_cert_path = ssl_client_cert_path
        self.timeout = timeout

        self.secmec = consts.SECMEC_EUSRIDPWD
        self.encoding = 'cp500'
        self.endian = 'little'
        self.prdid = 'SQL12010'
        self.pkgid = 'SYSSH200'
        self.pkgcnstkn = 'SYSLVL01'
        self.pkgsn = 65
        self.qryblksz = 65535
        self.private_key = secmec9.get_private()

        self.sock = None

    async def _initialize(self):
        self.sock = AsyncSocketStream(
            self.host, self.port,
            timeout=self.timeout,
            use_ssl=self.use_ssl,
            ssl_client_cert_path=self.ssl_client_cert_path,
        )
        await self.sock.connect()

        cur_id = 1
        cur_id = await _write_request_dss(
            self.sock,
            ddm.packEXCSAT(self, [
                cp.AGENT, 10,
                cp.SQLAM, 11,
                cp.CMNTCPIP, 5,
                cp.RDB, 12,
                cp.SECMGR, 9,
                cp.UNICODEMGR, 1208,
            ]),
            cur_id, False, False
        )

        cur_id = await _write_request_dss(
            self.sock,
            ddm.packACCSEC(
                self.database,
                self.secmec,
                secmec9.calc_public(self.private_key).to_bytes(32, byteorder='big')
                if self.secmec == consts.SECMEC_EUSRIDPWD else None
            ),
            cur_id, False, True
        )

        secmec, sectkn = await self._parse_accsecrd()

        cur_id = 1
        if secmec != self.secmec:
            self.secmec = secmec
            cur_id = await _write_request_dss(
                self.sock,
                ddm.packACCSEC(
                    self.database,
                    self.secmec,
                    secmec9.calc_public(self.private_key).to_bytes(32, byteorder='big')
                    if self.secmec == consts.SECMEC_EUSRIDPWD else None
                ),
                cur_id, False, False
            )

        cur_id = await _write_request_dss(
            self.sock,
            ddm.packSECCHK(
                secmec,
                sectkn,
                self.private_key,
                self.database,
                self.user,
                self.password,
                self.encoding
            ),
            cur_id, False, False
        )
        cur_id = await _write_request_dss(
            self.sock,
            ddm.packACCRDB(self.prdid, self.database, self.encoding),
            cur_id, False, True
        )

        await self._parse_response()

        await self._set_variables()

    async def __aenter__(self) -> 'AsyncConnection':
        return self

    async def __aexit__(self, exc: Any, value: Any, traceback: Any) -> None:
        await self.close()

    async def _set_variables(self):
        lc_type = locale.getlocale()[0]
        if lc_type is None:
            lc_type = "en_US"
        cur_id = 1
        cur_id = await _write_request_dss(
            self.sock,
            ddm.packEXCSAT_MGRLVLLS([cp.CCSIDMGR, 1208]),
            cur_id, False, False
        )
        cur_id = await _write_request_dss(
            self.sock,
            ddm.packEXCSQLSET(self.pkgid, None, 1, self.database),
            cur_id, True, False
        )
        cur_id = await _write_request_dss(
            self.sock,
            ddm.packSQLSTT("SET CLIENT WRKSTNNAME '{}'".format(platform.node())),
            cur_id, True, False
        )
        cur_id = await _write_request_dss(
            self.sock,
            ddm.packSQLSTT("SET CURRENT LOCALE LC_CTYPE='{}'".format(lc_type)),
            cur_id, False, False
        )
        cur_id = await _write_request_dss(
            self.sock,
            ddm.packRDBCMM(),
            cur_id, False, True
        )
        await self._parse_response()

    async def _execute(self, query, args):
        if args:
            cur_id = 1
            cur_id = await _write_request_dss(
                self.sock,
                ddm.packPRPSQLSTT(self.pkgid, self.pkgcnstkn, self.pkgsn, self.database),
                cur_id, True, False
            )
            cur_id = await _write_request_dss(
                self.sock,
                ddm.packSQLSTT(query),
                cur_id, False, False
            )
            cur_id = await _write_request_dss(
                self.sock,
                ddm.packDSCSQLSTT(self.pkgid, self.pkgcnstkn, self.pkgsn, self.database),
                cur_id, False, True
            )
            _, _, params_description = await self._parse_response()

            replaced = _replace_binary_params(query, args, params_description)
            if replaced:
                return await self._execute(*replaced)

            cur_id = 1
            cur_id = await _write_request_dss(
                self.sock,
                ddm.packEXCSQLSTT(self.pkgid, self.pkgcnstkn, self.pkgsn, self.database),
                cur_id, True, False
            )
            cur_id = await _write_request_dss(
                self.sock,
                ddm.packSQLDTA(params_description, args, self.endian),
                cur_id, False, True
            )
            await self._parse_response()
        else:
            cur_id = 1
            cur_id = await _write_request_dss(
                self.sock,
                ddm.packEXCSQLIMM(
                    self.pkgid,
                    self.pkgcnstkn,
                    self.pkgsn,
                    self.database
                ),
                cur_id, True, False
            )
            cur_id = await _write_request_dss(
                self.sock,
                ddm.packSQLSTT(query),
                cur_id, False, True
            )
            await self._parse_response()

    async def _query(self, query, args):
        if args:
            cur_id = 1
            cur_id = await _write_request_dss(
                self.sock,
                ddm.packPRPSQLSTT(self.pkgid, self.pkgcnstkn, self.pkgsn, self.database),
                cur_id, True, False
            )
            cur_id = await _write_request_dss(
                self.sock,
                ddm.packSQLSTT(query),
                cur_id, False, False
            )
            cur_id = await _write_request_dss(
                self.sock,
                ddm.packDSCSQLSTT(self.pkgid, self.pkgcnstkn, self.pkgsn, self.database),
                cur_id, False, True
            )
            _, description, params_description = await self._parse_response()

            replaced = _replace_binary_params(query, args, params_description)
            if replaced:
                return await self._query(*replaced)

            sqldta = ddm.packSQLDTA(params_description, args, self.endian)

            cur_id = 1
            cur_id = await _write_request_dss(
                self.sock,
                ddm.packOPNQRY_with_params(
                    self.pkgid, self.pkgcnstkn, self.pkgsn, self.database, self.qryblksz,
                ),
                cur_id, True, False
            )
            cur_id = await _write_request_dss(
                self.sock,
                sqldta,
                cur_id, False, True
            )
            rows, _, _ = await self._parse_response()

            return rows, description
        else:
            # Send all three together so Db2 includes EXTDTA (LOB data) in the
            # same response chain.  Sending OPNQRY separately causes Db2 to omit
            # EXTDTA, resulting in empty BLOB/CLOB/XML values.
            # continue_on_sqldard_only=True handles the rare case where Db2 sends
            # SQLDARD(s) in a separate chain before OPNQRYRM+QRYDSC.
            cur_id = 1
            cur_id = await _write_request_dss(
                self.sock,
                ddm.packPRPSQLSTT(self.pkgid, self.pkgcnstkn, self.pkgsn, self.database),
                cur_id, True, False
            )
            cur_id = await _write_request_dss(
                self.sock,
                ddm.packSQLSTT(query),
                cur_id, False, False
            )
            cur_id = await _write_request_dss(
                self.sock,
                ddm.packOPNQRY(self.pkgid, self.pkgcnstkn, self.pkgsn, self.database, self.qryblksz),
                cur_id, False, True
            )
            rows, description, _ = await self._parse_response(continue_on_sqldard_only=True)
            return rows, description

    def is_connect(self) -> bool:
        return bool(self.sock)

    def cursor(self, factory: type[AsyncCursor] | None = None, cursor_factory: type[AsyncCursor] | None = None) -> AsyncCursor:
        cur_factory = factory or cursor_factory or AsyncCursor
        return cur_factory(self)

    async def begin(self) -> None:
        # DRDA starts a unit of work implicitly
        pass

    async def commit(self) -> None:
        cur_id = 1
        cur_id = await _write_request_dss(
            self.sock,
            ddm.packRDBCMM(),
            cur_id, False, True
        )
        await self._parse_response()

    async def rollback(self) -> None:
        cur_id = 1
        cur_id = await _write_request_dss(
            self.sock,
            ddm.packRDBRLLBCK(),
            cur_id, False, True
        )
        await self._parse_response()

    async def close(self) -> None:
        cur_id = 1
        cur_id = await _write_request_dss(
            self.sock,
            ddm.packRDBRLLBCK(),
            cur_id, False, True
        )
        await self._parse_response()
        await self.sock.close()
