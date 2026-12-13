#!/usr/bin/env python3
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
"""Tests for db2 (asyncio)"""
import unittest
import asyncio
import os
import decimal
import datetime
import drda
import drda.aio
from drda import ddm
from drda import codepoint as cp
from drda.aio.stream import AsyncSocketStream
from drda.aio.connection import _read_dss, _write_request_dss

HOST = os.environ.get("DB2_HOST", "localhost")
DATABASE = os.environ.get("DB2_DATABASE", "testdb")
USER = os.environ.get("DB2_USER", "db2inst1")
PASSWORD = os.environ.get("DB2_PASSWORD", "password")
PORT = int(os.environ.get("DB2_PORT", 50000))
SSL_CLIENT_CERT_PATH = os.environ.get("SSL_CLIENT_CERT_PATH")


class FakeSock:
    "Synchronous fake socket for comparison with the async stream"
    def __init__(self, data=b''):
        self.data = bytearray(data)
        self.sent = bytearray()

    def recv(self, nbytes):
        r = bytes(self.data[:nbytes])
        del self.data[:nbytes]
        return r

    def send(self, b):
        self.sent += b


def _build_dss_frame(code_point, obj, cur_id=1, flag=1):
    obj_ln = len(obj) + 4
    dss_ln = obj_ln + 6
    return (
        dss_ln.to_bytes(2, byteorder='big') +
        bytes([0xD0, flag]) +
        cur_id.to_bytes(2, byteorder='big') +
        obj_ln.to_bytes(2, byteorder='big') +
        code_point.to_bytes(2, byteorder='big') +
        obj
    )


def _build_streaming_dss_frame(code_point, obj):
    return (
        (len(obj) + 10).to_bytes(2, byteorder='big') +
        b'\xd0\x03\x00\x01' +
        (0x8004).to_bytes(2, byteorder='big') +
        code_point.to_bytes(2, byteorder='big') +
        obj
    )


def _build_continued_dss_frame(code_point, obj_ln, obj):
    body = obj
    if obj_ln == 0x8008:
        body = len(obj).to_bytes(4, byteorder='big') + body
    first, remaining = body[:32757], body[32757:]
    assert len(remaining) == 32764
    return (
        b'\xff\xff\xd0\x53\x00\x01' +
        obj_ln.to_bytes(2, byteorder='big') +
        code_point.to_bytes(2, byteorder='big') +
        first +
        (0x7FFE).to_bytes(2, byteorder='big') +
        remaining
    )


class TestAsyncDSS(unittest.TestCase):
    """DSS packet read/write parity tests (no database server required)."""

    def test_write_request_dss(self):
        "async _write_request_dss must emit the same bytes as ddm.write_request_dss"
        async def run():
            packet = ddm.packRDBCMM()
            expected = FakeSock()
            ddm.write_request_dss(expected, packet, 1, False, True)

            received = []
            done = asyncio.Event()

            async def handle(reader, writer):
                received.append(await reader.read(4096))
                writer.close()
                done.set()

            server = await asyncio.start_server(handle, '127.0.0.1', 0)
            port = server.sockets[0].getsockname()[1]
            async with server:
                stream = AsyncSocketStream('127.0.0.1', port)
                await stream.connect()
                next_id = await _write_request_dss(stream, packet, 1, False, True)
                self.assertEqual(next_id, 2)
                await stream.close()
                await asyncio.wait_for(done.wait(), timeout=5)
            self.assertEqual(bytes(received[0]), bytes(expected.sent))

        asyncio.run(run())

    def test_read_dss(self):
        "async _read_dss must parse the same result as ddm.read_dss"
        async def run():
            obj = b'\x01\x02\x03\x04\x05'
            frame = _build_dss_frame(cp.SQLCARD, obj)
            expected = ddm.read_dss(FakeSock(frame))

            async def handle(reader, writer):
                writer.write(frame)
                await writer.drain()
                writer.close()

            server = await asyncio.start_server(handle, '127.0.0.1', 0)
            port = server.sockets[0].getsockname()[1]
            async with server:
                stream = AsyncSocketStream('127.0.0.1', port)
                await stream.connect()
                result = await _read_dss(stream)
                await stream.close()
            self.assertEqual(result, expected)
            self.assertEqual(result[3], cp.SQLCARD)
            self.assertEqual(result[4], obj)

        asyncio.run(run())

    def test_read_short_streaming_dss(self):
        "streaming Layer-B marker is valid in one DSS"
        frame = _build_streaming_dss_frame(cp.EXTDTA, b'abc')
        expected = ddm.read_dss(FakeSock(frame))

        async def run():
            async def handle(reader, writer):
                writer.write(frame)
                await writer.drain()
                writer.close()

            server = await asyncio.start_server(handle, '127.0.0.1', 0)
            port = server.sockets[0].getsockname()[1]
            async with server:
                stream = AsyncSocketStream('127.0.0.1', port)
                await stream.connect()
                result = await _read_dss(stream)
                await stream.close()
            return result

        result = asyncio.run(run())
        self.assertEqual(result, expected)
        self.assertEqual(result[4], b'abc')
        self.assertFalse(result[5])

    def test_read_continued_dss(self):
        "continued DSS must preserve payload and only page QRYDTA"
        cases = (
            (cp.QRYDTA, 0x8004, b'\xff\x00' + b'x' * 65519),
            (cp.QRYDTA, 0x8008, b'\xff\x00' + b'x' * 65515),
            (cp.EXTDTA, 0x8004, b'x' * 65521),
            (cp.EXTDTA, 0x8008, b'x' * 65517),
        )
        for code_point, obj_ln, obj in cases:
            with self.subTest(code_point=code_point, obj_ln=obj_ln):
                frame = _build_continued_dss_frame(
                    code_point, obj_ln, obj
                )
                expected = ddm.read_dss(FakeSock(frame))

                async def run():
                    async def handle(reader, writer):
                        writer.write(frame)
                        await writer.drain()
                        writer.close()

                    server = await asyncio.start_server(
                        handle, '127.0.0.1', 0
                    )
                    port = server.sockets[0].getsockname()[1]
                    async with server:
                        stream = AsyncSocketStream('127.0.0.1', port)
                        await stream.connect()
                        result = await _read_dss(stream)
                        await stream.close()
                    return result

                result = asyncio.run(run())
                self.assertEqual(result, expected)
                self.assertEqual(result[4], obj)
                self.assertEqual(result[5], code_point == cp.QRYDTA)

    def test_invalid_dss(self):
        "async _read_dss must reject invalid DSS packets"
        async def run():
            async def handle(reader, writer):
                writer.write(b'\x00\x06\xd1\x01\x00\x01')
                await writer.drain()
                writer.close()

            server = await asyncio.start_server(handle, '127.0.0.1', 0)
            port = server.sockets[0].getsockname()[1]
            async with server:
                stream = AsyncSocketStream('127.0.0.1', port)
                await stream.connect()
                with self.assertRaises(ConnectionError):
                    await _read_dss(stream)
                await stream.close()

        asyncio.run(run())

    def test_truncated_continued_dss(self):
        "continued DSS must reject a short final segment"
        prefix = (
            b'\xff\xff\xd0\x53\x00\x01' +
            (0x8004).to_bytes(2, byteorder='big') +
            cp.EXTDTA.to_bytes(2, byteorder='big') +
            b'x' * 32757 +
            (14).to_bytes(2, byteorder='big') +
            b'short'
        )
        with self.assertRaises(ConnectionError):
            ddm.read_dss(FakeSock(prefix))

        async def run():
            async def handle(reader, writer):
                writer.write(prefix)
                await writer.drain()
                writer.close()

            server = await asyncio.start_server(handle, '127.0.0.1', 0)
            port = server.sockets[0].getsockname()[1]
            async with server:
                stream = AsyncSocketStream('127.0.0.1', port)
                await stream.connect()
                with self.assertRaises(ConnectionError):
                    await _read_dss(stream)
                await stream.close()

        asyncio.run(run())

    def test_variable_continuation_lengths(self):
        "DSS rejects noncanonical continuation lengths"
        frame = (
            b'\xff\xff\xd0\x53\x00\x01' +
            (0x8004).to_bytes(2, byteorder='big') +
            cp.EXTDTA.to_bytes(2, byteorder='big') +
            b'x' * 32757 +
            (0x8004).to_bytes(2, byteorder='big') +
            b'xx' +
            (0x0005).to_bytes(2, byteorder='big') +
            b'xxx'
        )
        with self.assertRaises(ConnectionError):
            ddm.read_dss(FakeSock(frame))

        async def run():
            async def handle(reader, writer):
                writer.write(frame)
                await writer.drain()
                writer.close()

            server = await asyncio.start_server(handle, '127.0.0.1', 0)
            port = server.sockets[0].getsockname()[1]
            async with server:
                stream = AsyncSocketStream('127.0.0.1', port)
                await stream.connect()
                with self.assertRaises(ConnectionError):
                    await _read_dss(stream)
                await stream.close()

        asyncio.run(run())

    def test_invalid_object_length_markers(self):
        frames = (
            (
                (13).to_bytes(2, byteorder='big') + b'\xd0\x03\x00\x01' +
                (0x8005).to_bytes(2, byteorder='big') +
                cp.EXTDTA.to_bytes(2, byteorder='big') + b'abc'
            ),
            (
                b'\xff\xff\xd0\x53\x00\x01' +
                (4).to_bytes(2, byteorder='big') +
                cp.QRYDTA.to_bytes(2, byteorder='big') +
                b'x' * 32757 + (3).to_bytes(2, byteorder='big') + b'y'
            ),
        )
        for frame in frames:
            with self.subTest(frame=frame[:10]):
                with self.assertRaises(ConnectionError):
                    ddm.read_dss(FakeSock(frame))

    def test_invalid_initial_dss_length(self):
        frame = (
            (0x800A).to_bytes(2, byteorder='big') +
            b'\xd0\x03\x00\x01'
        )
        with self.assertRaises(ConnectionError):
            ddm.read_dss(FakeSock(frame))

    def test_continued_ordinary_object(self):
        obj = b'x' * 32763
        frame = (
            b'\xff\xff\xd0\x53\x00\x01' +
            (0x7FFF).to_bytes(2, byteorder='big') +
            cp.SQLCARD.to_bytes(2, byteorder='big') +
            obj[:32757] +
            (8).to_bytes(2, byteorder='big') +
            obj[32757:]
        )
        self.assertEqual(ddm.read_dss(FakeSock(frame))[4], obj)

        async def run():
            async def handle(reader, writer):
                writer.write(frame)
                await writer.drain()
                writer.close()

            server = await asyncio.start_server(handle, '127.0.0.1', 0)
            port = server.sockets[0].getsockname()[1]
            async with server:
                stream = AsyncSocketStream('127.0.0.1', port)
                await stream.connect()
                result = await _read_dss(stream)
                await stream.close()
            self.assertEqual(result[4], obj)

        asyncio.run(run())

    def test_truncated_layer_b_headers(self):
        frames = (
            b'\x00\x08\xd0\x03\x00\x01\x80\x04',
            b'\x00\x08\xd0\x03\x00\x01\x00\x01',
        )
        for frame in frames:
            with self.subTest(frame=frame):
                with self.assertRaises(ConnectionError):
                    ddm.read_dss(FakeSock(frame))

                async def run():
                    async def handle(reader, writer):
                        writer.write(frame)
                        await writer.drain()
                        writer.close()

                    server = await asyncio.start_server(
                        handle, '127.0.0.1', 0
                    )
                    port = server.sockets[0].getsockname()[1]
                    async with server:
                        stream = AsyncSocketStream('127.0.0.1', port)
                        await stream.connect()
                        with self.assertRaises(ConnectionError):
                            await _read_dss(stream)
                        await stream.close()

                asyncio.run(run())


class TestAsyncBasic(unittest.IsolatedAsyncioTestCase):

    async def asyncSetUp(self):
        self.connection = await drda.aio.connect(
            host=HOST,
            database=DATABASE,
            user=USER,
            password=PASSWORD,
            port=PORT,
            use_ssl=bool(SSL_CLIENT_CERT_PATH),
            ssl_client_cert_path=SSL_CLIENT_CERT_PATH,
        )
        cur = self.connection.cursor()
        try:
            await cur.execute("DROP TABLE test_basic")
        except drda.OperationalError:
            pass
        await cur.execute("""
            CREATE TABLE test_basic (
                s varchar(20),
                i int,
                d1 decimal(2, 1),
                d2 decimal(11, 2)
            )
            """)
        await self.connection.commit()

    async def asyncTearDown(self):
        await self.connection.close()

    async def test_basic(self):
        cur = self.connection.cursor()
        await cur.execute("SELECT * FROM test_basic")
        self.assertEqual(cur.description, [
            ('S', 449, 20, 20, 0, 0, None),
            ('I', 497, 4, 4, 0, 0, None),
            ('D1', 485, 0, 0, 2, 1, None),
            ('D2', 485, 0, 0, 11, 2, None)
        ])
        self.assertEqual(await cur.fetchall(), [])

        await cur.execute("""
            INSERT INTO test_basic (s, i, d1, d2) VALUES
                ('abcdefghijklmnopq', 1, 1.1, 123456789.12),
                ('B', 2, 1.2, -2),
                ('C', 3, null, null)
        """)
        await cur.execute("SELECT * FROM test_basic")
        self.assertEqual(await cur.fetchall(), [
            ('abcdefghijklmnopq', 1, decimal.Decimal('1.1'), decimal.Decimal('123456789.12')),
            ('B', 2, decimal.Decimal('1.2'), decimal.Decimal('-2.00')),
            ('C', 3, None, None)
        ])

        await cur.execute(
            "SELECT * FROM test_basic where s=?",
            ["abcdefghijklmnopq"]
        )
        self.assertEqual(await cur.fetchall(), [
            ('abcdefghijklmnopq', 1, decimal.Decimal('1.1'), decimal.Decimal('123456789.12')),
        ])

        await cur.execute(
            "SELECT * FROM test_basic where s=? and i=?",
            ["abcdefghijklmnopq", 1]
        )
        self.assertEqual(await cur.fetchall(), [
            ('abcdefghijklmnopq', 1, decimal.Decimal('1.1'), decimal.Decimal('123456789.12')),
        ])

        await cur.execute("UPDATE test_basic SET s='abc' WHERE i=?", [1])
        await cur.execute("SELECT * FROM test_basic where i=?", [1])
        self.assertEqual(await cur.fetchone(), (
            'abc', 1, decimal.Decimal('1.1'), decimal.Decimal('123456789.12'),
        ))

    async def test_error(self):
        cur = self.connection.cursor()
        with self.assertRaises(drda.OperationalError):
            await cur.execute("invalid query")

    async def test_split_qrydta(self):
        cur = self.connection.cursor()
        try:
            await cur.execute("DROP TABLE test_split_qrydta")
        except drda.OperationalError:
            pass
        await cur.execute("""
            CREATE TABLE test_split_qrydta (
                s varchar(4096)
            )
        """)
        value = "x" * 4096
        for _ in range(20):
            await cur.execute(
                "INSERT INTO test_split_qrydta(s) VALUES(?)", [value]
            )
        await cur.execute("SELECT * FROM test_split_qrydta")
        self.assertEqual(await cur.fetchall(), [(value,)] * 20)

    async def test_async_iterator(self):
        cur = self.connection.cursor()
        await cur.execute("""
            INSERT INTO test_basic (s, i, d1, d2) VALUES
                ('A', 1, 1.1, 1.11),
                ('B', 2, 2.2, 2.22)
        """)
        await cur.execute("SELECT * FROM test_basic ORDER BY i")
        rows = []
        async for row in cur:
            rows.append(row)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0][0], 'A')
        self.assertEqual(rows[1][0], 'B')

    async def test_context_manager(self):
        async with self.connection.cursor() as cur:
            await cur.execute("SELECT * FROM test_basic")
            self.assertEqual(await cur.fetchall(), [])
        self.assertTrue(cur.closed)

    async def test_dict_cursor(self):
        cur = self.connection.cursor(drda.aio.AsyncDictCursor)
        await cur.execute("INSERT INTO test_basic (s, i) VALUES ('test', 42)")
        await cur.execute("SELECT s, i FROM test_basic")
        row = await cur.fetchone()
        self.assertIsInstance(row, dict)
        self.assertEqual(row['S'], 'test')
        self.assertEqual(row['I'], 42)


class TestAsyncDataType(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.connection = await drda.aio.connect(
            host=HOST,
            database=DATABASE,
            user=USER,
            password=PASSWORD,
            port=PORT,
            use_ssl=bool(SSL_CLIENT_CERT_PATH),
            ssl_client_cert_path=SSL_CLIENT_CERT_PATH,
        )

    async def asyncTearDown(self):
        await self.connection.close()

    async def test_datetime(self):
        cur = self.connection.cursor()
        try:
            await cur.execute("DROP TABLE test_datetime")
        except drda.OperationalError:
            pass
        await cur.execute("""
            CREATE TABLE test_datetime (
                d date,
                t time,
                dt timestamp
            )
        """)
        await cur.execute("""
            INSERT INTO test_datetime (d, t, dt) VALUES (?, ?, ?)""", [
            datetime.date(2019, 4, 30),
            datetime.time(12, 34, 56),
            datetime.datetime(2019, 4, 30, 12, 34, 56, 123456)
        ])
        await cur.execute("SELECT * FROM test_datetime")
        self.assertEqual(await cur.fetchall(), [(
            datetime.date(2019, 4, 30),
            datetime.time(12, 34, 56),
            datetime.datetime(2019, 4, 30, 12, 34, 56, 123456)
        )])

    async def test_bool(self):
        cur = self.connection.cursor()
        try:
            await cur.execute("""
                CREATE TABLE test_bool (
                    b1 boolean,
                    b2 boolean not null,
                    b3 boolean
                )
            """)
        except drda.OperationalError:
            pass
        await cur.execute("DELETE FROM test_bool")
        await cur.execute("""
            INSERT INTO test_bool (b1, b2, b3) VALUES (TRUE, FALSE, NULL)
        """)
        await cur.execute("SELECT * FROM test_bool")
        self.assertEqual(await cur.fetchall(), [(True, False, None)])

    async def test_parameterized_select_lobs_with_trailing_column(self):
        cur = self.connection.cursor()
        try:
            await cur.execute("DROP TABLE test_parameterized_lob")
        except drda.OperationalError:
            pass
        await cur.execute("""
            CREATE TABLE test_parameterized_lob (
                id int NOT NULL PRIMARY KEY,
                b_not_null blob(100000) NOT NULL,
                c_not_null clob(100000) NOT NULL,
                b blob(100000),
                c clob(100000),
                created_at timestamp NOT NULL
            )
        """)
        await cur.execute("""
            INSERT INTO test_parameterized_lob VALUES
                (1, BLOB(X'01'), 'not null', NULL, NULL,
                 TIMESTAMP('2024-01-01 00:00:00')),
                (2, CAST('' AS BLOB(100000)), '', CAST('' AS BLOB(100000)),
                 '', TIMESTAMP('2024-01-02 00:00:00')),
                (3, BLOB(X'0203'), 'required clob', BLOB(X'0405'),
                 'optional clob',
                 TIMESTAMP('2024-01-03 03:04:05.123456')),
                (4, BLOB(X'06'),
                 CAST(REPEAT('x', 30000) AS CLOB(100000)) ||
                 CAST(REPEAT('x', 30000) AS CLOB(100000)) ||
                 CAST(REPEAT('x', 10000) AS CLOB(100000)),
                 NULL,
                 CAST(REPEAT('x', 30000) AS CLOB(100000)) ||
                 CAST(REPEAT('x', 30000) AS CLOB(100000)) ||
                 CAST(REPEAT('x', 10000) AS CLOB(100000)),
                 TIMESTAMP('2024-01-04 00:00:00'))
        """)

        await cur.execute("""
            SELECT id, b_not_null, c_not_null, b, c, created_at
            FROM test_parameterized_lob
            WHERE id >= ?
            ORDER BY id
        """, [1])

        self.assertEqual(await cur.fetchall(), [
            (1, b'\x01', 'not null', None, None,
             datetime.datetime(2024, 1, 1)),
            (2, b'', '', b'', '', datetime.datetime(2024, 1, 2)),
            (3, b'\x02\x03', 'required clob', b'\x04\x05',
             'optional clob',
             datetime.datetime(2024, 1, 3, 3, 4, 5, 123456)),
            (4, b'\x06', 'x' * 70000, None, 'x' * 70000,
             datetime.datetime(2024, 1, 4)),
        ])


if __name__ == "__main__":
    unittest.main()
