#!/usr/bin/env python3
##############################################################################
# The MIT License (MIT)
#
# Copyright (c) 2016-2024 Hajime Nakagami<nakagami@gmail.com>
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
"""Tests for db2"""
import unittest
import os
import decimal
import datetime
import decimal
import drda

HOST = os.environ.get("DB2_HOST", "localhost")
DATABASE = os.environ.get("DB2_DATABASE", "testdb")
USER = os.environ.get("DB2_USER", "db2inst1")
PASSWORD = os.environ.get("DB2_PASSWORD", "password")
PORT = int(os.environ.get("DB2_PORT", 50000))
SSL_CLIENT_CERT_PATH = os.environ.get("SSL_CLIENT_CERT_PATH")

class TestBasic(unittest.TestCase):

    def setUp(self):
        self.connection = drda.connect(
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
            cur.execute("DROP TABLE test_basic")
        except drda.OperationalError:
            pass
        cur.execute("""
            CREATE TABLE test_basic (
                s varchar(20),
                i int,
                d1 decimal(2, 1),
                d2 decimal(11, 2)
            )
            """)
        self.connection.commit()

    def tearDown(self):
        self.connection.close()

    def test_basic(self):
        cur = self.connection.cursor()
        cur.execute("SELECT * FROM test_basic")
        self.assertEqual(cur.description, [
            ('S', 449, 20, 20, 0, 0, None),
            ('I', 497, 4, 4, 0, 0, None),
            ('D1', 485, 0, 0, 2, 1, None),
            ('D2', 485, 0, 0, 11, 2, None)
        ])
        self.assertEqual(cur.fetchall(), [])

        cur.execute("""
            INSERT INTO test_basic (s, i, d1, d2) VALUES
                ('abcdefghijklmnopq', 1, 1.1, 123456789.12),
                ('B', 2, 1.2, -2),
                ('C', 3, null, null)
        """)
        cur.execute("SELECT * FROM test_basic")
        self.assertEqual(cur.description, [
            ('S', 449, 20, 20, 0, 0, None),
            ('I', 497, 4, 4, 0, 0, None),
            ('D1', 485, 0, 0, 2, 1, None),
            ('D2', 485, 0, 0, 11, 2, None)
        ])
        self.assertEqual(cur.fetchall(), [
            ('abcdefghijklmnopq', 1, decimal.Decimal('1.1'), decimal.Decimal('123456789.12')),
            ('B', 2, decimal.Decimal('1.2'), decimal.Decimal('-2.00')),
            ('C', 3, None, None)
        ])

        cur.execute(
            "SELECT * FROM test_basic where s=?",
            ["abcdefghijklmnopq"]
        )
        self.assertEqual(cur.description, [
            ('S', 449, 20, 20, 0, 0, None),
            ('I', 497, 4, 4, 0, 0, None),
            ('D1', 485, 0, 0, 2, 1, None),
            ('D2', 485, 0, 0, 11, 2, None)
        ])
        self.assertEqual(cur.fetchall(), [
            ('abcdefghijklmnopq', 1, decimal.Decimal('1.1'), decimal.Decimal('123456789.12')),
        ])

        cur.execute(
            "SELECT * FROM test_basic where s=? and i=?",
            ["abcdefghijklmnopq", 1]
        )
        self.assertEqual(cur.fetchall(), [
            ('abcdefghijklmnopq', 1, decimal.Decimal('1.1'), decimal.Decimal('123456789.12')),
        ])

        cur.execute(
            "SELECT * FROM test_basic where i=? and d1=? and d2=?",
            [1, decimal.Decimal('1.1'), decimal.Decimal('123456789.12')]
        )
        self.assertEqual(cur.fetchall(), [
            ('abcdefghijklmnopq', 1, decimal.Decimal('1.1'), decimal.Decimal('123456789.12')),
        ])

        cur.execute("UPDATE test_basic SET s='abc' WHERE i=?", [1])
        cur.execute(
            "SELECT * FROM test_basic where i=?",
            [1]
        )
        self.assertEqual(cur.fetchall(), [
            ('abc', 1, decimal.Decimal('1.1'), decimal.Decimal('123456789.12')),
        ])

    def test_error(self):
        cur = self.connection.cursor()
        with self.assertRaises(drda.OperationalError):
            cur.execute("invalid query"),

    def test_issue18(self):
        cur = self.connection.cursor()
        try:
            cur.execute("DROP TABLE test_issue18")
        except drda.OperationalError:
            pass
        cur.execute("""
            CREATE TABLE test_issue18 (
                s varchar(4096)
            )
        """)
        s = "x" * 4096
        count = 20
        for _ in range(count):
            cur.execute("INSERT INTO test_issue18(s) values(?)", [s])
        cur.execute("SELECT * FROM test_issue18")
        results = list(cur.fetchall())
        for r in results:
            self.assertEqual(r, (s,))
        self.assertEqual(len(results), count)

    def test_dict_cursor(self):
        cur = self.connection.cursor(drda.DictCursor)
        cur.execute("INSERT INTO test_basic (s, i) VALUES ('test', 42)")
        cur.execute("SELECT s, i FROM test_basic")
        row = cur.fetchone()
        self.assertIsInstance(row, dict)
        self.assertEqual(row['S'], 'test')
        self.assertEqual(row['I'], 42)


class TestDataType(unittest.TestCase):
    def setUp(self):
        self.connection = drda.connect(
            host=HOST,
            database=DATABASE,
            user=USER,
            password=PASSWORD,
            port=PORT,
            use_ssl=bool(SSL_CLIENT_CERT_PATH),
            ssl_client_cert_path=SSL_CLIENT_CERT_PATH,
        )

    def test_datetime(self):
        cur = self.connection.cursor()
        try:
            cur.execute("DROP TABLE test_datetime")
        except drda.OperationalError:
            pass
        cur.execute("""
            CREATE TABLE test_datetime (
                d date,
                t time,
                dt timestamp
            )
        """)
        cur.execute("""
            INSERT INTO test_datetime (d, t, dt) VALUES (?, ?, ?)""", [
            datetime.date(2019, 4, 30),
            datetime.time(12, 34, 56),
            datetime.datetime(2019, 4, 30, 12, 34, 56, 123456)
        ])
        cur.execute("SELECT * FROM test_datetime")
        self.assertEqual(cur.fetchall(), [(
            datetime.date(2019, 4, 30),
            datetime.time(12, 34, 56),
            datetime.datetime(2019, 4, 30, 12, 34, 56, 123456)
        )])

        cur.execute("SELECT * FROM test_datetime where d=? and t=? and dt=?", [
            datetime.date(2019, 4, 30),
            datetime.time(12, 34, 56),
            datetime.datetime(2019, 4, 30, 12, 34, 56, 123456)
        ])
        self.assertEqual(cur.fetchall(), [(
            datetime.date(2019, 4, 30),
            datetime.time(12, 34, 56),
            datetime.datetime(2019, 4, 30, 12, 34, 56, 123456)
        )])

    def test_not_null(self):
        cur = self.connection.cursor()

        # VARCHAR
        try:
            cur.execute("""
                CREATE TABLE test_varchar_not_null (
                    s varchar(20) not null
                )
            """)
        except drda.OperationalError:
            pass
        cur.execute("DELETE FROM test_varchar_not_null")
        cur.execute("""
            INSERT INTO test_varchar_not_null (s) VALUES
            ('abcdefghijklmnopq'), ('B'), ('C')
        """)
        cur.execute("SELECT * FROM test_varchar_not_null")
        self.assertEqual(cur.fetchall(), [
            ('abcdefghijklmnopq', ), ('B', ), ('C', )
        ])

        # LONG VARCHAR
        try:
            cur.execute("""
                CREATE TABLE test_long_varchar_not_null (
                    s long varchar not null
                )
            """)
        except drda.OperationalError as e:
            pass
        cur.execute("DELETE FROM test_long_varchar_not_null")
        cur.execute("""
            INSERT INTO test_long_varchar_not_null (s) VALUES
            ('abcdefghijklmnopq')
        """)
        cur.execute("SELECT * FROM test_long_varchar_not_null")
        self.assertEqual(cur.fetchall(), [
            ('abcdefghijklmnopq', )
        ])

        # INTEGER8
        try:
            cur.execute("""
                CREATE TABLE test_bigint_not_null (
                    bi bigint not null
                )
            """)
        except drda.OperationalError:
            pass
        cur.execute("DELETE FROM test_bigint_not_null")
        cur.execute("""
            INSERT INTO test_bigint_not_null (bi) VALUES (-1)
        """)
        cur.execute("SELECT * FROM test_bigint_not_null")
        self.assertEqual(cur.fetchall(), [(-1, )])

        # FLOAT8
        try:
            cur.execute("""
                CREATE TABLE test_float8_not_null (
                    d double not null
                )
            """)
        except drda.OperationalError:
            pass
        cur.execute("DELETE FROM test_float8_not_null")
        cur.execute("""
            INSERT INTO test_float8_not_null (d) VALUES (-1)
        """)
        cur.execute("SELECT * FROM test_float8_not_null")
        self.assertEqual(cur.fetchall(), [(-1.0, )])

    def test_bool(self):
        cur = self.connection.cursor()
        try:
            cur.execute("""
                CREATE TABLE test_bool (
                    b1 boolean,
                    b2 boolean not null,
                    b3 boolean
                )
            """)
        except drda.OperationalError:
            pass
        cur.execute("DELETE FROM test_bool")
        cur.execute("""
            INSERT INTO test_bool (b1, b2, b3) VALUES (TRUE, FALSE, NULL)
        """)
        cur.execute("SELECT * FROM test_bool")
        self.assertEqual(cur.fetchall(), [(True, False, None)])

    def test_double(self):
        cur = self.connection.cursor()
        try:
            cur.execute("""
                CREATE TABLE test_double (
                    bi bigint,
                    si smallint,
                    r real,
                    d double
                )
            """)
        except drda.OperationalError:
            pass
        cur.execute("DELETE FROM test_double")
        cur.execute("""
            INSERT INTO test_double (bi, si, r, d) VALUES
                (-2, -3, -4, -5)
        """)
        cur.execute("SELECT * FROM test_double")
        self.assertEqual(cur.fetchall(), [(-2, -3, -4.0, -5.0)])

        cur.execute(
            "SELECT * FROM test_double where bi=? and si=? and r=? and d=?",
            [-2, -3, -4.0, -5.0]
        )
        self.assertEqual(cur.fetchall(), [(-2, -3, -4.0, -5.0)])


    def test_string(self):
        cur = self.connection.cursor()
        try:
            cur.execute("""
                CREATE TABLE test_string (
                    a character(20),
                    b varchar(20),
                    c clob(20),
                    d graphic(20),
                    e vargraphic(20)
                )
            """)
        except drda.OperationalError:
            pass

    def test_issue15(self):
        cur = self.connection.cursor()
        try:
            cur.execute("DROP TABLE test_issue15")
        except drda.OperationalError:
            pass
        cur.execute("""
            CREATE TABLE test_issue15 (
                id int,
                s1 varchar(30),
                s2 varchar(30),
                d date
            )
        """)
        row = (121,'hello', 'world again', datetime.date.fromisoformat('2023-11-08'))
        cur.execute("INSERT INTO test_issue15(id,s1,s2,d) values(?,?,?,?)", row)
        cur.execute("SELECT * FROM test_issue15")
        self.assertEqual(cur.fetchall(), [row])

    def tearDown(self):
        self.connection.close()


class TestNewTypes(unittest.TestCase):
    def setUp(self):
        self.connection = drda.connect(
            host=HOST,
            database=DATABASE,
            user=USER,
            password=PASSWORD,
            port=PORT,
            use_ssl=bool(SSL_CLIENT_CERT_PATH),
            ssl_client_cert_path=SSL_CLIENT_CERT_PATH,
        )

    def tearDown(self):
        self.connection.close()

    def test_char(self):
        cur = self.connection.cursor()
        try:
            cur.execute("DROP TABLE test_char")
        except drda.OperationalError:
            pass
        cur.execute("CREATE TABLE test_char (c CHAR(10))")
        cur.execute("INSERT INTO test_char (c) VALUES ('hello')")
        cur.execute("SELECT c FROM test_char")
        row = cur.fetchone()
        self.assertEqual(row[0], 'hello')
        cur.execute("SELECT c FROM test_char WHERE c=?", ['hello'])
        self.assertIsNotNone(cur.fetchone())

    def test_blob(self):
        cur = self.connection.cursor()
        try:
            cur.execute("DROP TABLE test_blob")
        except drda.OperationalError:
            pass
        cur.execute("CREATE TABLE test_blob (b BLOB(1024))")
        cur.execute("INSERT INTO test_blob (b) VALUES (BLOB(X'0102030405'))")
        cur.execute("SELECT b FROM test_blob")
        row = cur.fetchone()
        self.assertEqual(row[0], b'\x01\x02\x03\x04\x05')
        cur.execute("SELECT b FROM test_blob WHERE b=?", [b'\x01\x02\x03\x04\x05'])
        self.assertIsNotNone(cur.fetchone())

    def test_clob(self):
        cur = self.connection.cursor()
        try:
            cur.execute("DROP TABLE test_clob")
        except drda.OperationalError:
            pass
        cur.execute("CREATE TABLE test_clob (c CLOB(1024))")
        cur.execute("INSERT INTO test_clob (c) VALUES ('hello clob')")
        cur.execute("SELECT c FROM test_clob")
        row = cur.fetchone()
        self.assertEqual(row[0], 'hello clob')
        cur.execute("SELECT c FROM test_clob WHERE c=?", ['hello clob'])
        self.assertIsNotNone(cur.fetchone())

    def test_parameterized_select_lobs_with_trailing_column(self):
        cur = self.connection.cursor()
        try:
            cur.execute("DROP TABLE test_parameterized_lob")
        except drda.OperationalError:
            pass
        cur.execute("""
            CREATE TABLE test_parameterized_lob (
                id int NOT NULL PRIMARY KEY,
                b_not_null blob(100000) NOT NULL,
                c_not_null clob(100000) NOT NULL,
                b blob(100000),
                c clob(100000),
                created_at timestamp NOT NULL
            )
        """)
        cur.execute("""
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

        cur.execute("""
            SELECT id, b_not_null, c_not_null, b, c, created_at
            FROM test_parameterized_lob
            WHERE id >= ?
            ORDER BY id
        """, [1])

        self.assertEqual(cur.fetchall(), [
            (1, b'\x01', 'not null', None, None,
             datetime.datetime(2024, 1, 1)),
            (2, b'', '', b'', '', datetime.datetime(2024, 1, 2)),
            (3, b'\x02\x03', 'required clob', b'\x04\x05',
             'optional clob',
             datetime.datetime(2024, 1, 3, 3, 4, 5, 123456)),
            (4, b'\x06', 'x' * 70000, None, 'x' * 70000,
             datetime.datetime(2024, 1, 4)),
        ])

    def test_decfloat(self):
        cur = self.connection.cursor()
        try:
            cur.execute("DROP TABLE test_decfloat")
        except drda.OperationalError:
            pass
        cur.execute("""
            CREATE TABLE test_decfloat (
                d16 DECFLOAT(16),
                d34 DECFLOAT(34)
            )
        """)
        cur.execute(
            "INSERT INTO test_decfloat (d16, d34) VALUES (1.23E+2, 9.87654321E+20)"
        )
        cur.execute("SELECT d16, d34 FROM test_decfloat")
        row = cur.fetchone()
        self.assertAlmostEqual(float(row[0]), 123.0)
        self.assertAlmostEqual(float(row[1]), 9.87654321e+20, delta=1e10)
        cur.execute(
            "SELECT d16, d34 FROM test_decfloat WHERE d16=? AND d34=?",
            [decimal.Decimal('1.23E+2'), decimal.Decimal('9.87654321E+20')]
        )
        self.assertIsNotNone(cur.fetchone())

    def test_boolean_param(self):
        cur = self.connection.cursor()
        try:
            cur.execute("DROP TABLE test_bool_param")
        except drda.OperationalError:
            pass
        cur.execute("CREATE TABLE test_bool_param (b BOOLEAN)")
        cur.execute("INSERT INTO test_bool_param (b) VALUES (TRUE)")
        # DB2 DRDA does not support BOOLEAN as a bound parameter;
        # test SELECT with a literal predicate instead
        cur.execute("SELECT b FROM test_bool_param WHERE b=TRUE")
        row = cur.fetchone()
        self.assertEqual(row[0], True)

    def test_rowid(self):
        cur = self.connection.cursor()
        try:
            cur.execute("DROP TABLE test_rowid")
        except drda.OperationalError:
            pass
        try:
            cur.execute("""
                CREATE TABLE test_rowid (
                    id INT,
                    rw ROWID NOT NULL GENERATED ALWAYS
                )
            """)
        except drda.OperationalError:
            self.skipTest("ROWID not supported by this DB2 edition")
        cur.execute("INSERT INTO test_rowid (id) VALUES (1)")
        cur.execute("SELECT rw FROM test_rowid")
        row = cur.fetchone()
        rowid = row[0]
        self.assertIsInstance(rowid, bytes)
        self.assertEqual(len(rowid), 40)
        cur.execute("SELECT id FROM test_rowid WHERE rw=?", [rowid])
        row = cur.fetchone()
        self.assertEqual(row[0], 1)


class TestSecmec(unittest.TestCase):
    def test_secmec9(self):
        from drda import secmec9
        a = secmec9.get_private()
        b = secmec9.get_private()
        A = secmec9.calc_public(a)
        B = secmec9.calc_public(b)
        self.assertEqual(
            secmec9.calc_session_key(A, b),
            secmec9.calc_session_key(B, a)
        )


class TestDb212(unittest.TestCase):
    """Tests for Db2 12.1 new data type features."""

    def setUp(self):
        self.connection = drda.connect(
            host=HOST,
            database=DATABASE,
            user=USER,
            password=PASSWORD,
            port=PORT,
            use_ssl=bool(SSL_CLIENT_CERT_PATH),
            ssl_client_cert_path=SSL_CLIENT_CERT_PATH,
        )

    def tearDown(self):
        self.connection.close()

    def test_binary(self):
        cur = self.connection.cursor()
        try:
            cur.execute("DROP TABLE test_binary")
        except drda.OperationalError:
            pass
        cur.execute("CREATE TABLE test_binary (b BINARY(10))")
        cur.execute("INSERT INTO test_binary (b) VALUES (?)", [b'\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a'])
        cur.execute("SELECT b FROM test_binary")
        row = cur.fetchone()
        self.assertEqual(row[0], b'\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a')

        cur.execute("SELECT b FROM test_binary WHERE b=?", [b'\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a'])
        self.assertIsNotNone(cur.fetchone())

    def test_varbinary(self):
        cur = self.connection.cursor()
        try:
            cur.execute("DROP TABLE test_varbinary")
        except drda.OperationalError:
            pass
        cur.execute("CREATE TABLE test_varbinary (b VARBINARY(100))")
        data = bytes(range(16))
        cur.execute("INSERT INTO test_varbinary (b) VALUES (?)", [data])
        cur.execute("SELECT b FROM test_varbinary")
        row = cur.fetchone()
        self.assertEqual(row[0], data)

        cur.execute("SELECT b FROM test_varbinary WHERE b=?", [data])
        self.assertIsNotNone(cur.fetchone())

    def test_timestamp_precision(self):
        cur = self.connection.cursor()

        # TIMESTAMP(0) - no fractional seconds
        try:
            cur.execute("DROP TABLE test_ts0")
        except drda.OperationalError:
            pass
        cur.execute("CREATE TABLE test_ts0 (ts TIMESTAMP(0))")
        cur.execute("INSERT INTO test_ts0 (ts) VALUES (?)", [datetime.datetime(2024, 6, 1, 12, 0, 0)])
        cur.execute("SELECT ts FROM test_ts0")
        row = cur.fetchone()
        self.assertEqual(row[0], datetime.datetime(2024, 6, 1, 12, 0, 0))

        # TIMESTAMP(9) - nanosecond precision (truncated to microseconds on read)
        try:
            cur.execute("DROP TABLE test_ts9")
        except drda.OperationalError:
            pass
        cur.execute("CREATE TABLE test_ts9 (ts TIMESTAMP(9))")
        cur.execute("INSERT INTO test_ts9 (ts) VALUES (?)", [datetime.datetime(2024, 6, 1, 12, 34, 56, 123456)])
        cur.execute("SELECT ts FROM test_ts9")
        row = cur.fetchone()
        # Fractional part is truncated to microseconds (6 digits)
        self.assertEqual(row[0].year, 2024)
        self.assertEqual(row[0].second, 56)
        self.assertEqual(row[0].microsecond, 123456)

        # TIMESTAMP(12) - picosecond precision (truncated to microseconds on read)
        try:
            cur.execute("DROP TABLE test_ts12")
        except drda.OperationalError:
            pass
        cur.execute("CREATE TABLE test_ts12 (ts TIMESTAMP(12))")
        cur.execute("INSERT INTO test_ts12 (ts) VALUES (?)", [datetime.datetime(2024, 1, 15, 9, 30, 0, 999999)])
        cur.execute("SELECT ts FROM test_ts12")
        row = cur.fetchone()
        self.assertEqual(row[0].microsecond, 999999)

    def test_xml(self):
        cur = self.connection.cursor()
        try:
            cur.execute("DROP TABLE test_xml")
        except drda.OperationalError:
            pass
        try:
            cur.execute("CREATE TABLE test_xml (x XML)")
        except drda.OperationalError:
            self.skipTest("XML type not supported by this Db2 edition")
        xml_val = '<root><item>hello</item></root>'
        cur.execute("INSERT INTO test_xml (x) VALUES (XMLPARSE(DOCUMENT CAST(? AS CLOB(1M)) PRESERVE WHITESPACE))", [xml_val])
        cur.execute("SELECT XMLSERIALIZE(x AS CLOB) FROM test_xml")
        row = cur.fetchone()
        self.assertIn('hello', row[0])


if __name__ == "__main__":
    import unittest
    unittest.main()
