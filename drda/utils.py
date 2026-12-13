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

import binascii
import decimal
import datetime
import struct

DRDA_TYPE_INTEGER = 0x02
DRDA_TYPE_NINTEGER = 0x03
DRDA_TYPE_SMALL = 0x04
DRDA_TYPE_NSMALL = 0x05
DRDA_TYPE_1BYTE_INT = 0x06
DRDA_TYPE_N1BYTE_INT = 0x07
DRDA_TYPE_FLOAT16 = 0x08
DRDA_TYPE_NFLOAT16 = 0x09
DRDA_TYPE_FLOAT8 = 0x0A
DRDA_TYPE_NFLOAT8 = 0x0B
DRDA_TYPE_FLOAT4 = 0x0C
DRDA_TYPE_NFLOAT4 = 0x0D
DRDA_TYPE_DECIMAL = 0x0E
DRDA_TYPE_NDECIMAL = 0x0F
DRDA_TYPE_ZDECIMAL = 0x10
DRDA_TYPE_NZDECIMAL = 0x11
DRDA_TYPE_NUMERIC_CHAR = 0x12
DRDA_TYPE_NNUMERIC_CHAR = 0x13
DRDA_TYPE_RSET_LOC = 0x14
DRDA_TYPE_NRSET_LOC = 0x15
DRDA_TYPE_INTEGER8 = 0x16
DRDA_TYPE_NINTEGER8 = 0x17
DRDA_TYPE_LOBLOC = 0x18
DRDA_TYPE_NLOBLOC = 0x19
DRDA_TYPE_CLOBLOC = 0x1A
DRDA_TYPE_NCLOBLOC = 0x1B
DRDA_TYPE_DBCSCLOBLOC = 0x1C
DRDA_TYPE_NDBCSCLOBLOC = 0x1D
DRDA_TYPE_ROWID = 0x1E
DRDA_TYPE_NROWID = 0x1F
DRDA_TYPE_DATE = 0x20
DRDA_TYPE_NDATE = 0x21
DRDA_TYPE_TIME = 0x22
DRDA_TYPE_NTIME = 0x23
DRDA_TYPE_TIMESTAMP = 0x24
DRDA_TYPE_NTIMESTAMP = 0x25
DRDA_TYPE_FIXBYTE = 0x26
DRDA_TYPE_NFIXBYTE = 0x27
DRDA_TYPE_VARBYTE = 0x28
DRDA_TYPE_NVARBYTE = 0x29
DRDA_TYPE_LONGVARBYTE = 0x2A
DRDA_TYPE_NLONGVARBYTE = 0x2B
DRDA_TYPE_NTERMBYTE = 0x2C
DRDA_TYPE_NNTERMBYTE = 0x2D
DRDA_TYPE_CSTR = 0x2E
DRDA_TYPE_NCSTR = 0x2F
DRDA_TYPE_CHAR = 0x30
DRDA_TYPE_NCHAR = 0x31
DRDA_TYPE_VARCHAR = 0x32
DRDA_TYPE_NVARCHAR = 0x33
DRDA_TYPE_LONG = 0x34
DRDA_TYPE_NLONG = 0x35
DRDA_TYPE_GRAPHIC = 0x36
DRDA_TYPE_NGRAPHIC = 0x37
DRDA_TYPE_VARGRAPH = 0x38
DRDA_TYPE_NVARGRAPH = 0x39
DRDA_TYPE_LONGRAPH = 0x3A
DRDA_TYPE_NLONGRAPH = 0x3B
DRDA_TYPE_MIX = 0x3C
DRDA_TYPE_NMIX = 0x3D
DRDA_TYPE_VARMIX = 0x3E
DRDA_TYPE_NVARMIX = 0x3F
DRDA_TYPE_LONGMIX = 0x40
DRDA_TYPE_NLONGMIX = 0x41
DRDA_TYPE_CSTRMIX = 0x42
DRDA_TYPE_NCSTRMIX = 0x43
DRDA_TYPE_PSCLBYTE = 0x44
DRDA_TYPE_NPSCLBYTE = 0x45
DRDA_TYPE_LSTR = 0x46
DRDA_TYPE_NLSTR = 0x47
DRDA_TYPE_LSTRMIX = 0x48
DRDA_TYPE_NLSTRMIX = 0x49
DRDA_TYPE_SDATALINK = 0x4C
DRDA_TYPE_NSDATALINK = 0x4D
DRDA_TYPE_MDATALINK = 0x4E
DRDA_TYPE_NMDATALINK = 0x4F
DRDA_TYPE_BOOLEAN = 0xBE
DRDA_TYPE_NBOOLEAN = 0xBF
DRDA_TYPE_DECFLOAT = 0xBA
DRDA_TYPE_NDECFLOAT = 0xBB
DRDA_TYPE_FIXBYTES = 0xC0    # Db2 inline fixed-length binary (non-nullable)
DRDA_TYPE_NFIXBYTES = 0xC1   # Db2 inline fixed-length binary (nullable)
DRDA_TYPE_VARBINARY = 0xC2   # inline VARBINARY (non-nullable)
DRDA_TYPE_NVARBINARY = 0xC3  # inline VARBINARY (nullable)
DRDA_TYPE_LOBBYTES = 0xC8    # inline BLOB (non-nullable)
DRDA_TYPE_NLOBBYTES = 0xC9   # inline BLOB (nullable)
DRDA_TYPE_LOBCSBCS = 0xCE   # inline CLOB single-byte char (non-nullable)
DRDA_TYPE_NLOBCSBCS = 0xCF  # inline CLOB single-byte char (nullable)

LOB_BY_VALUE_MARKERS = frozenset((0x8000, 0x8002, 0x8004, 0x8006, 0x8008))


def _dpd_decode(dpd):
    """Decode a 10-bit DPD (Densely Packed Decimal) value to 3 decimal digits."""
    b9=(dpd>>9)&1; b8=(dpd>>8)&1; b7=(dpd>>7)&1; b6=(dpd>>6)&1; b5=(dpd>>5)&1
    b4=(dpd>>4)&1; b3=(dpd>>3)&1; b2=(dpd>>2)&1; b1=(dpd>>1)&1; b0=dpd&1
    if not b3:
        return b9*4+b8*2+b7, b6*4+b5*2+b4, b2*4+b1*2+b0
    if not b2 and not b1:
        return b9*4+b8*2+b7, b6*4+b5*2+b4, 8+b0
    if not b2 and b1:
        return b9*4+b8*2+b7, 8+b4, b6*4+b5*2+b0
    if b2 and not b1:
        return 8+b7, b6*4+b5*2+b4, b9*4+b8*2+b0
    # b3=b2=b1=1
    if not b6 and not b5:
        return 8+b7, 8+b4, b9*4+b8*2+b0
    if not b6 and b5:
        return 8+b7, b9*4+b8*2+b4, 8+b0
    if b6 and not b5:
        return b9*4+b8*2+b7, 8+b4, 8+b0
    return 8+b7, 8+b4, 8+b0  # b6=b5=b3=b2=b1=1


def _dpd_encode(d2, d1, d0):
    """Encode 3 decimal digits (each 0-9) to a 10-bit DPD value."""
    h2, h1, h0 = d2 >= 8, d1 >= 8, d0 >= 8
    v2, v1, v0 = d2 & 7, d1 & 7, d0 & 7
    if not h2 and not h1 and not h0:
        return (v2 << 7) | (v1 << 4) | v0
    elif not h2 and not h1 and h0:
        return (v2 << 7) | (v1 << 4) | 8 | (v0 & 1)
    elif not h2 and h1 and not h0:
        return (v2 << 7) | (((v0 >> 2) & 1) << 6) | (((v0 >> 1) & 1) << 5) | ((v1 & 1) << 4) | (1 << 3) | (1 << 1) | (v0 & 1)
    elif h2 and not h1 and not h0:
        return (((v0 >> 2) & 1) << 9) | (((v0 >> 1) & 1) << 8) | ((v2 & 1) << 7) | (v1 << 4) | (1 << 3) | (1 << 2) | (v0 & 1)
    elif h2 and h1 and not h0:
        return (((v0 >> 2) & 1) << 9) | (((v0 >> 1) & 1) << 8) | ((v2 & 1) << 7) | ((v1 & 1) << 4) | (1 << 3) | (1 << 2) | (1 << 1) | (v0 & 1)
    elif h2 and not h1 and h0:
        return (((v1 >> 2) & 1) << 9) | (((v1 >> 1) & 1) << 8) | ((v2 & 1) << 7) | (1 << 5) | ((v1 & 1) << 4) | (1 << 3) | (1 << 2) | (1 << 1) | (v0 & 1)
    elif not h2 and h1 and h0:
        return (v2 << 7) | (1 << 6) | ((v1 & 1) << 4) | (1 << 3) | (1 << 2) | (1 << 1) | (v0 & 1)
    else:  # all high
        return ((v2 & 1) << 7) | (1 << 6) | (1 << 5) | ((v1 & 1) << 4) | (1 << 3) | (1 << 2) | (1 << 1) | (v0 & 1)


def _decode_dfp(data):
    """Decode IEEE 754-2008 DPD decimal floating-point bytes to Python Decimal."""
    n_bytes = len(data)
    if n_bytes == 8:
        bias, n_dpd_groups, exp_cont_bits = 398, 5, 8
    else:  # 16 bytes (DECFLOAT(34))
        bias, n_dpd_groups, exp_cont_bits = 6176, 11, 12
    coeff_cont_bits = n_dpd_groups * 10
    total_bits = n_bytes * 8
    w = int.from_bytes(data, 'big')
    sign = (w >> (total_bits - 1)) & 1
    G = (w >> (total_bits - 6)) & 0x1F
    E = (w >> coeff_cont_bits) & ((1 << exp_cont_bits) - 1)
    T = w & ((1 << coeff_cont_bits) - 1)
    # Special: Infinity and NaN
    if G >= 0x1C:
        if G & 0x02:  # G[1]=1 → NaN
            return decimal.Decimal('NaN')
        return decimal.Decimal('-Infinity') if sign else decimal.Decimal('Infinity')
    # Extract leading digit and biased exponent
    if G >= 0x18:  # G[4:3]="11", G[2]="0": large leading digit (8 or 9)
        biased_exp = ((G & 0x03) << exp_cont_bits) | E
        leading_digit = 8 + ((G >> 2) & 1)
    else:
        biased_exp = ((G >> 3) << exp_cont_bits) | E
        leading_digit = G & 0x07
    # Decode DPD groups (MSB group first) to get continuation digits
    digits = [leading_digit]
    for i in range(n_dpd_groups - 1, -1, -1):
        d2, d1, d0 = _dpd_decode((T >> (i * 10)) & 0x3FF)
        digits.extend([d2, d1, d0])
    exp = biased_exp - bias
    return decimal.Decimal((sign, tuple(digits), exp))


def _encode_dfp(v, n_bytes):
    """Encode Python Decimal to IEEE 754-2008 DPD decimal floating-point bytes."""
    if n_bytes == 8:
        bias, n_dpd_groups, exp_cont_bits, max_digits = 398, 5, 8, 16
    else:  # 16 bytes (DECFLOAT(34))
        bias, n_dpd_groups, exp_cont_bits, max_digits = 6176, 11, 12, 34
    coeff_cont_bits = n_dpd_groups * 10
    total_bits = n_bytes * 8
    sign, digits, exp = v.as_tuple()
    if v.is_infinite():
        w = (sign << (total_bits - 1)) | (0x1C << (total_bits - 6))
        return w.to_bytes(n_bytes, 'big')
    if v.is_nan():
        w = (sign << (total_bits - 1)) | (0x1E << (total_bits - 6))
        return w.to_bytes(n_bytes, 'big')
    # Pad digits with leading zeros to max_digits length
    n_cont_digits = n_dpd_groups * 3
    padded = (0,) * (max_digits - len(digits)) + tuple(digits)
    leading_digit = padded[0]
    cont_digits = padded[1:]
    # Pad cont_digits to n_cont_digits (in case digits was shorter than max_digits - 1)
    cont_digits = (0,) * (n_cont_digits - len(cont_digits)) + cont_digits
    biased_exp = exp + bias
    if leading_digit >= 8:
        # Large leading digit form: G[4:3]="11", G[2]=leading_digit-8, G[1:0]=exp top bits
        G = 0x18 | ((leading_digit - 8) << 2) | (biased_exp >> exp_cont_bits)
    else:
        G = ((biased_exp >> exp_cont_bits) << 3) | leading_digit
    E = biased_exp & ((1 << exp_cont_bits) - 1)
    # Encode continuation digits as DPD groups (MSB group first)
    T = 0
    for i in range(n_dpd_groups):
        T = (T << 10) | _dpd_encode(cont_digits[i * 3], cont_digits[i * 3 + 1], cont_digits[i * 3 + 2])
    w = (sign << (total_bits - 1)) | (G << (total_bits - 6)) | (E << coeff_cont_bits) | T
    return w.to_bytes(n_bytes, 'big')


# ------------------------------------------------------------------------------
# DRDA Stream Parsing Optimization Strategy & Maintenance Guide
#
# When executing queries, row data is received inside QRYDTA response packets.
# Both Connection._parse_response and AsyncConnection._parse_response iterate
# across all rows by invoking `read_field()` for each column.
#
# Performance Invariants for Future Maintenance:
# 1. O(1) Nullable Membership: `_NULLABLE_TYPES` is an immutable `frozenset`.
#    Never replace it with a list or tuple, as doing so introduces an O(N) linear
#    scan across 44+ type codes on every single column evaluation.
# 2. Direct Stream I/O: In hot decoding loops, cache `read = stream.read` locally
#    to invoke Python C-level stream buffer reading directly without auxiliary
#    function call frame overhead.
# 3. Frequency-ordered Branch Ladder: High-frequency relational types (integers,
#    strings) must remain at the top of the if/elif ladder in `read_field()` to
#    minimize branch misses and failed equality checks on the hot path.
# 4. Precompiled Structs: Repetitive packing/unpacking (e.g. floats, headers)
#    must use precompiled `struct.Struct` instances instead of ad-hoc calls to
#    `struct.unpack()`, avoiding repeated format string re-parsing.
# ------------------------------------------------------------------------------

_NULLABLE_TYPES = frozenset((
    DRDA_TYPE_NINTEGER, DRDA_TYPE_NSMALL, DRDA_TYPE_N1BYTE_INT, DRDA_TYPE_NFLOAT16,
    DRDA_TYPE_NFLOAT8, DRDA_TYPE_NFLOAT4, DRDA_TYPE_NDECIMAL, DRDA_TYPE_NNUMERIC_CHAR,
    DRDA_TYPE_NRSET_LOC, DRDA_TYPE_NINTEGER8, DRDA_TYPE_NLOBLOC, DRDA_TYPE_NCLOBLOC,
    DRDA_TYPE_NDBCSCLOBLOC, DRDA_TYPE_NROWID, DRDA_TYPE_NDATE, DRDA_TYPE_NTIME,
    DRDA_TYPE_NTIMESTAMP, DRDA_TYPE_NFIXBYTE, DRDA_TYPE_NVARBYTE, DRDA_TYPE_NLONGVARBYTE,
    DRDA_TYPE_NTERMBYTE, DRDA_TYPE_NNTERMBYTE, DRDA_TYPE_NCSTR, DRDA_TYPE_NCHAR,
    DRDA_TYPE_NVARCHAR, DRDA_TYPE_NLONG, DRDA_TYPE_NGRAPHIC, DRDA_TYPE_NVARGRAPH,
    DRDA_TYPE_NLONGRAPH, DRDA_TYPE_NMIX, DRDA_TYPE_NVARMIX, DRDA_TYPE_NLONGMIX,
    DRDA_TYPE_NCSTRMIX, DRDA_TYPE_NPSCLBYTE, DRDA_TYPE_NLSTR, DRDA_TYPE_NLSTRMIX,
    DRDA_TYPE_NSDATALINK, DRDA_TYPE_NMDATALINK, DRDA_TYPE_NBOOLEAN, DRDA_TYPE_NDECFLOAT,
    DRDA_TYPE_NLOBBYTES, DRDA_TYPE_NLOBCSBCS, DRDA_TYPE_NVARBINARY, DRDA_TYPE_NFIXBYTES,
))

_STRUCT_FLOAT4_BE = struct.Struct('>f')
_STRUCT_FLOAT4_LE = struct.Struct('<f')
_STRUCT_FLOAT8_BE = struct.Struct('>d')
_STRUCT_FLOAT8_LE = struct.Struct('<d')


class _LobPlaceholder:
    __slots__ = ('length',)

    def __init__(self, length):
        self.length = length


def _extract_length(ps: bytes) -> int:
    """
    Extract byte length from a DRDA descriptor field, masking out the high
    flag bit (0x8000) that indicates nullable or inline column attributes.
    """
    return int.from_bytes(ps, byteorder='big') & 0x7FFF


def read_from_stream(stream, nbytes):
    return stream.read(nbytes)

def read_field(t, ps, stream, endian):
    """
    Read one column field value from a DRDA QRYDTA stream.

    DRDA Protocol & Optimization Context:
    - In DRDA, QRYDTA transmits row data sequentially according to QRYDSC.
    - Nullable types carry a 1-byte null indicator flag (0xFF indicates NULL).
      Using an O(1) frozenset for `_NULLABLE_TYPES` avoids linear tuple scans
      across 44 types on every single column.
    - Caching `stream.read` directly removes intermediate Python function call
      overhead on the hot path.
    - High-frequency data types (integers and strings) are fast-pathed to minimize
      branching and comparisons on each row.
    - Struct instances for floats are precompiled to eliminate repetitive format
      parsing.

    t: DRDA type code
    ps: precision and scale or length bytes
    stream: input bytes stream (e.g. io.BytesIO)
    endian: 'big' or 'little'
    """
    read = stream.read
    if t in _NULLABLE_TYPES:
        if read(1) == b'\xFF':
            return None

    # Check high-frequency types first (integers, strings) to minimize branch checks
    if t in (
        DRDA_TYPE_SMALL, DRDA_TYPE_NSMALL, DRDA_TYPE_NINTEGER8,
        DRDA_TYPE_INTEGER8, DRDA_TYPE_INTEGER, DRDA_TYPE_NINTEGER,
    ):
        ln = int.from_bytes(ps, byteorder='big')
        return int.from_bytes(read(ln), byteorder=endian, signed=True)
    elif t in (
        DRDA_TYPE_VARMIX, DRDA_TYPE_NVARMIX,
        DRDA_TYPE_LONGMIX, DRDA_TYPE_NLONGMIX,
        DRDA_TYPE_VARCHAR, DRDA_TYPE_NVARCHAR, DRDA_TYPE_LONG, DRDA_TYPE_NLONG,
    ):
        ln = int.from_bytes(read(2), byteorder='big')
        return read(ln).decode('utf-8')
    elif t in (DRDA_TYPE_CHAR, DRDA_TYPE_NCHAR, DRDA_TYPE_MIX, DRDA_TYPE_NMIX):
        ln = int.from_bytes(ps, byteorder='big')
        return read(ln).decode('utf-8').rstrip(' ')
    elif t in (DRDA_TYPE_NFLOAT8, DRDA_TYPE_FLOAT8):
        ln = int.from_bytes(ps, byteorder='big')
        s = _STRUCT_FLOAT8_BE if endian == 'big' else _STRUCT_FLOAT8_LE
        return s.unpack(read(ln))[0]
    elif t in (DRDA_TYPE_NFLOAT4, DRDA_TYPE_FLOAT4):
        ln = int.from_bytes(ps, byteorder='big')
        s = _STRUCT_FLOAT4_BE if endian == 'big' else _STRUCT_FLOAT4_LE
        return s.unpack(read(ln))[0]
    elif t in (DRDA_TYPE_ROWID, DRDA_TYPE_NROWID):
        ln = int.from_bytes(ps, byteorder='big')
        return bytes(read(ln))
    elif t in (DRDA_TYPE_FIXBYTE, DRDA_TYPE_NFIXBYTE, DRDA_TYPE_FIXBYTES, DRDA_TYPE_NFIXBYTES):
        ln = _extract_length(ps)
        return bytes(read(ln))
    elif t in (DRDA_TYPE_VARBINARY, DRDA_TYPE_NVARBINARY, DRDA_TYPE_VARBYTE, DRDA_TYPE_NVARBYTE):
        ln = int.from_bytes(read(2), byteorder='big')
        return bytes(read(ln))
    elif t in (DRDA_TYPE_LONGVARBYTE, DRDA_TYPE_NLONGVARBYTE):
        ln = int.from_bytes(read(4), byteorder='big')
        return bytes(read(ln))
    elif t in (DRDA_TYPE_LOBLOC, DRDA_TYPE_NLOBLOC, DRDA_TYPE_CLOBLOC, DRDA_TYPE_NCLOBLOC,
               DRDA_TYPE_DBCSCLOBLOC, DRDA_TYPE_NDBCSCLOBLOC):
        ln = int.from_bytes(ps, byteorder='big')
        return bytes(read(ln))
    elif t in (DRDA_TYPE_DECFLOAT, DRDA_TYPE_NDECFLOAT):
        ln = int.from_bytes(ps, byteorder='big')
        return _decode_dfp(read(ln))
    elif t == DRDA_TYPE_NDECIMAL:
        (p, s) = (ps[0], ps[1])
        ln = p + 1
        if ln % 2:
            ln += 1
        ln //= 2
        digits_sign = binascii.b2a_hex(read(ln)).decode('ascii')
        sign = 0 if digits_sign[-1] == 'c' else 1
        v = decimal.Decimal(digits_sign[:-1])
        return decimal.Decimal((sign, v.as_tuple()[1], -s))
    elif t in (DRDA_TYPE_TIMESTAMP, DRDA_TYPE_NTIMESTAMP):
        ln = int.from_bytes(ps, byteorder='big')
        v = read(ln).decode('utf-8').rstrip()
        # Format: YYYY-MM-DD-HH.MM.SS[.FFFFFFFFFFFF] (19 chars base + optional fractional)
        if len(v) > 19:
            date_part = v[:19]
            frac = v[20:]  # skip the '.' separator at index 19
            # Truncate or pad fractional seconds to 6 digits (microseconds)
            frac6 = frac[:6].ljust(6, '0')
            dt = datetime.datetime.strptime(date_part, "%Y-%m-%d-%H.%M.%S")
            return dt.replace(microsecond=int(frac6))
        else:
            return datetime.datetime.strptime(v, "%Y-%m-%d-%H.%M.%S")
    elif t in (DRDA_TYPE_DATE, DRDA_TYPE_NDATE):
        ln = int.from_bytes(ps, byteorder='big')
        v = read(ln).decode('utf-8')
        v = datetime.datetime.strptime(v, "%Y-%m-%d")
        return datetime.date(v.year, v.month, v.day)
    elif t in (DRDA_TYPE_TIME, DRDA_TYPE_NTIME):
        ln = int.from_bytes(ps, byteorder='big')
        v = read(ln).decode('utf-8')
        try:
            v = datetime.datetime.strptime(v, "%H:%M:%S")
        except ValueError:
            v = datetime.datetime.strptime(v, "%H.%M.%S")
        return datetime.time(v.hour, v.minute, v.second)
    elif t in (DRDA_TYPE_VARGRAPH, DRDA_TYPE_NVARGRAPH, DRDA_TYPE_GRAPHIC, DRDA_TYPE_NGRAPHIC):
        ln = int.from_bytes(ps, byteorder='big')
        return read(ln).decode('utf-8').rstrip(' ')
    elif t in (DRDA_TYPE_BOOLEAN, DRDA_TYPE_NBOOLEAN):
        ln = int.from_bytes(ps, byteorder='big')
        return True if int.from_bytes(read(ln), byteorder='big') else False
    elif t in (DRDA_TYPE_LOBBYTES, DRDA_TYPE_NLOBBYTES):
        # LOB data is delivered via EXTDTA; QRYDTA contains a placeholder.
        # ps encodes the placeholder size (high bit = nullable, already handled above).
        ln = _extract_length(ps)
        placeholder = read(ln)
        if len(placeholder) != ln:
            raise ValueError("truncated LOB placeholder")
        return _LobPlaceholder(int.from_bytes(placeholder[1:], byteorder='big'))
    elif t in (DRDA_TYPE_LOBCSBCS, DRDA_TYPE_NLOBCSBCS):
        # Same as above but for character LOBs (CLOB).
        ln = _extract_length(ps)
        placeholder = read(ln)
        if len(placeholder) != ln:
            raise ValueError("truncated LOB placeholder")
        return _LobPlaceholder(int.from_bytes(placeholder[1:], byteorder='big'))
    else:
        raise ValueError("UnknownType(%s)" % hex(t))


def escape_parameter(v):
    t = type(v)
    if v is None:
        return 'NULL'
    elif t == str:
        return "'" + v.replace(u"'", u"''") + "'"
    elif t == decimal.Decimal:
        return "'" + str(v) + "'"
    elif t == int or t == float:
        return str(v)
    else:
        return "'" + str(v) + "'"
