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
import socket
import ssl
import platform
import locale
import collections
from collections.abc import Sequence
from typing import Any

from drda import codepoint as cp
from drda import consts
from drda import ddm
from drda import secmec9
from drda import utils
from drda.cursor import Cursor


def _replace_binary_params(query, args, params_description):
    binary_param_indices = {
        i for i, d in enumerate(params_description)
        if d[1] == consts.DB2_SQLTYPE_NBLOB and isinstance(args[i], (bytes, bytearray))
    }
    if not binary_param_indices:
        return None

    rewritten_query = []
    rewritten_args = []
    param_index = 0
    in_string = False
    i = 0
    while i < len(query):
        c = query[i]
        if c == "'":
            rewritten_query.append(c)
            if in_string and i + 1 < len(query) and query[i + 1] == "'":
                rewritten_query.append(query[i + 1])
                i += 2
                continue
            in_string = not in_string
        elif c == '?' and not in_string:
            if param_index >= len(args):
                return None
            if param_index in binary_param_indices:
                rewritten_query.append("BLOB(X'{}')".format(bytes(args[param_index]).hex()))
            else:
                rewritten_query.append(c)
                rewritten_args.append(args[param_index])
            param_index += 1
        else:
            rewritten_query.append(c)
        i += 1

    if param_index != len(args):
        return None
    return ''.join(rewritten_query), rewritten_args


class Connection:
    def _parse_response(self, continue_on_sqldard_only=False):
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
                dss_type, chained, correlation_id, code_point, obj, more_data = ddm.read_dss(self.sock)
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
                ddm.write_request_dss(
                    self.sock, cntqry_pkt, cntqry_cur_id, False, True
                )
                qrydta_more_data = False
                chained = True
            elif need_cntqry:
                cntqry_pkt = ddm.packCNTQRY(
                    self.pkgid, self.pkgcnstkn, self.pkgsn, self.database, self.qryblksz,
                    qryinsid=qryinsid,
                )
                ddm.write_request_dss(self.sock, cntqry_pkt, cntqry_cur_id, False, True)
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

    def _parse_accsecrd(self):
        secmec = sectkn = None
        chained = True
        while chained:
            dss_type, chained, correlation_id, code_point, obj, more_data = ddm.read_dss(self.sock)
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

        self.secmec = consts.SECMEC_EUSRIDPWD
        self.encoding = 'cp500'
        self.endian = 'little'
        self.prdid = 'SQL12010'
        self.pkgid = 'SYSSH200'
        self.pkgcnstkn = 'SYSLVL01'
        self.pkgsn = 65
        self.qryblksz = 65535
        self.private_key = secmec9.get_private()

        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        if timeout is not None:
            self.sock.settimeout(timeout)
        if use_ssl:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            if ssl_client_cert_path:
                # Load the server's CA certificate to verify the server's identity.
                # For self-signed servers (e.g. IBM Db2 on Cloud), pass the
                # certificate_base64-decoded PEM file here.
                context.load_verify_locations(ssl_client_cert_path)
            # server_hostname enables SNI and hostname verification.
            # Required by ssl.PROTOCOL_TLS_CLIENT (check_hostname=True).
            self.sock = context.wrap_socket(self.sock, server_hostname=self.host)
        self.sock.connect((self.host, self.port))

        cur_id = 1
        cur_id = ddm.write_request_dss(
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

        cur_id = ddm.write_request_dss(
            self.sock,
            ddm.packACCSEC(
                self.database,
                self.secmec,
                secmec9.calc_public(self.private_key).to_bytes(32, byteorder='big')
                if self.secmec == consts.SECMEC_EUSRIDPWD else None
            ),
            cur_id, False, True
        )

        secmec, sectkn = self._parse_accsecrd()

        cur_id = 1
        if secmec != self.secmec:
            self.secmec = secmec
            cur_id = ddm.write_request_dss(
                self.sock,
                ddm.packACCSEC(
                    self.database,
                    self.secmec,
                    secmec9.calc_public(self.private_key).to_bytes(32, byteorder='big')
                    if self.secmec == consts.SECMEC_EUSRIDPWD else None
                ),
                cur_id, False, False
            )

        cur_id = ddm.write_request_dss(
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
        cur_id = ddm.write_request_dss(
            self.sock,
            ddm.packACCRDB(self.prdid, self.database, self.encoding),
            cur_id, False, True
        )

        self._parse_response()

        self._set_variables()

    def __enter__(self) -> 'Connection':
        return self

    def __exit__(self, exc: Any, value: Any, traceback: Any) -> None:
        self.close()

    def _set_variables(self):
        lc_type = locale.getlocale()[0]
        if lc_type is None:
            lc_type = "en_US"
        cur_id = 1
        cur_id = ddm.write_request_dss(
            self.sock,
            ddm.packEXCSAT_MGRLVLLS([cp.CCSIDMGR, 1208]),
            cur_id, False, False
        )
        cur_id = ddm.write_request_dss(
            self.sock,
            ddm.packEXCSQLSET(self.pkgid, None, 1, self.database),
            cur_id, True, False
        )
        cur_id = ddm.write_request_dss(
            self.sock,
            ddm.packSQLSTT("SET CLIENT WRKSTNNAME '{}'".format(platform.node())),
            cur_id, True, False
        )
        cur_id = ddm.write_request_dss(
            self.sock,
            ddm.packSQLSTT("SET CURRENT LOCALE LC_CTYPE='{}'".format(lc_type)),
            cur_id, False, False
        )
        cur_id = ddm.write_request_dss(
            self.sock,
            ddm.packRDBCMM(),
            cur_id, False, True
        )
        self._parse_response()

    def _execute(self, query, args):
        if args:
            cur_id = 1
            cur_id = ddm.write_request_dss(
                self.sock,
                ddm.packPRPSQLSTT(self.pkgid, self.pkgcnstkn, self.pkgsn, self.database),
                cur_id, True, False
            )
            cur_id = ddm.write_request_dss(
                self.sock,
                ddm.packSQLSTT(query),
                cur_id, False, False
            )
            cur_id = ddm.write_request_dss(
                self.sock,
                ddm.packDSCSQLSTT(self.pkgid, self.pkgcnstkn, self.pkgsn, self.database),
                cur_id, False, True
            )
            _, _, params_description = self._parse_response()

            replaced = _replace_binary_params(query, args, params_description)
            if replaced:
                return self._execute(*replaced)

            cur_id = 1
            cur_id = ddm.write_request_dss(
                self.sock,
                ddm.packEXCSQLSTT(self.pkgid, self.pkgcnstkn, self.pkgsn, self.database),
                cur_id, True, False
            )
            cur_id = ddm.write_request_dss(
                self.sock,
                ddm.packSQLDTA(params_description, args, self.endian),
                cur_id, False, True
            )
            self._parse_response()
        else:
            cur_id = 1
            cur_id = ddm.write_request_dss(
                self.sock,
                ddm.packEXCSQLIMM(
                    self.pkgid,
                    self.pkgcnstkn,
                    self.pkgsn,
                    self.database
                ),
                cur_id, True, False
            )
            cur_id = ddm.write_request_dss(
                self.sock,
                ddm.packSQLSTT(query),
                cur_id, False, True
            )
            self._parse_response()

    def _query(self, query, args):
        if args:
            cur_id = 1
            cur_id = ddm.write_request_dss(
                self.sock,
                ddm.packPRPSQLSTT(self.pkgid, self.pkgcnstkn, self.pkgsn, self.database),
                cur_id, True, False
            )
            cur_id = ddm.write_request_dss(
                self.sock,
                ddm.packSQLSTT(query),
                cur_id, False, False
            )
            cur_id = ddm.write_request_dss(
                self.sock,
                ddm.packDSCSQLSTT(self.pkgid, self.pkgcnstkn, self.pkgsn, self.database),
                cur_id, False, True
            )
            _, description, params_description = self._parse_response()

            replaced = _replace_binary_params(query, args, params_description)
            if replaced:
                return self._query(*replaced)

            sqldta = ddm.packSQLDTA(params_description, args, self.endian)

            cur_id = 1
            cur_id = ddm.write_request_dss(
                self.sock,
                ddm.packOPNQRY_with_params(
                    self.pkgid, self.pkgcnstkn, self.pkgsn, self.database, self.qryblksz,
                ),
                cur_id, True, False
            )
            cur_id = ddm.write_request_dss(
                self.sock,
                sqldta,
                cur_id, False, True
            )
            rows, _, _ = self._parse_response()

            return rows, description
        else:
            # Send all three together so Db2 includes EXTDTA (LOB data) in the
            # same response chain.  Sending OPNQRY separately causes Db2 to omit
            # EXTDTA, resulting in empty BLOB/CLOB/XML values.
            # continue_on_sqldard_only=True handles the rare case where Db2 sends
            # SQLDARD(s) in a separate chain before OPNQRYRM+QRYDSC.
            cur_id = 1
            cur_id = ddm.write_request_dss(
                self.sock,
                ddm.packPRPSQLSTT(self.pkgid, self.pkgcnstkn, self.pkgsn, self.database),
                cur_id, True, False
            )
            cur_id = ddm.write_request_dss(
                self.sock,
                ddm.packSQLSTT(query),
                cur_id, False, False
            )
            cur_id = ddm.write_request_dss(
                self.sock,
                ddm.packOPNQRY(self.pkgid, self.pkgcnstkn, self.pkgsn, self.database, self.qryblksz),
                cur_id, False, True
            )
            rows, description, _ = self._parse_response(continue_on_sqldard_only=True)
            return rows, description

    def is_connect(self) -> bool:
        return bool(self.sock)

    def cursor(self, factory: type[Cursor] | None = None, cursor_factory: type[Cursor] | None = None) -> Cursor:
        cur_factory = factory or cursor_factory or Cursor
        return cur_factory(self)

    def begin(self) -> None:
        # DRDA starts a unit of work implicitly
        pass

    def commit(self) -> None:
        cur_id = 1
        cur_id = ddm.write_request_dss(
            self.sock,
            ddm.packRDBCMM(),
            cur_id, False, True
        )
        self._parse_response()

    def rollback(self) -> None:
        cur_id = 1
        cur_id = ddm.write_request_dss(
            self.sock,
            ddm.packRDBRLLBCK(),
            cur_id, False, True
        )
        self._parse_response()

    def close(self) -> None:
        cur_id = 1
        cur_id = ddm.write_request_dss(
            self.sock,
            ddm.packRDBRLLBCK(),
            cur_id, False, True
        )
        self._parse_response()
        self.sock.close()
