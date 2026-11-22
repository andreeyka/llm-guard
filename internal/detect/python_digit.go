/*
UNICODE LICENSE V3

COPYRIGHT AND PERMISSION NOTICE

Copyright © 2001-2024 Unicode, Inc.

NOTICE TO USER: Carefully read the following legal agreement. BY
DOWNLOADING, INSTALLING, COPYING OR OTHERWISE USING DATA FILES, AND/OR
SOFTWARE, YOU UNEQUIVOCALLY ACCEPT, AND AGREE TO BE BOUND BY, ALL OF THE
TERMS AND CONDITIONS OF THIS AGREEMENT. IF YOU DO NOT AGREE, DO NOT
DOWNLOAD, INSTALL, COPY, DISTRIBUTE OR USE THE DATA FILES OR SOFTWARE.

Permission is hereby granted, free of charge, to any person obtaining a
copy of data files and any associated documentation (the "Data Files") or
software and any associated documentation (the "Software") to deal in the
Data Files or Software without restriction, including without limitation
the rights to use, copy, modify, merge, publish, distribute, and/or sell
copies of the Data Files or Software, and to permit persons to whom the
Data Files or Software are furnished to do so, provided that either (a)
this copyright and permission notice appear with all copies of the Data
Files or Software, or (b) this copyright and permission notice appear in
associated Documentation.

THE DATA FILES AND SOFTWARE ARE PROVIDED "AS IS", WITHOUT WARRANTY OF ANY
KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT OF
THIRD PARTY RIGHTS.

IN NO EVENT SHALL THE COPYRIGHT HOLDER OR HOLDERS INCLUDED IN THIS NOTICE
BE LIABLE FOR ANY CLAIM, OR ANY SPECIAL INDIRECT OR CONSEQUENTIAL DAMAGES,
OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS,
WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION,
ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THE DATA
FILES OR SOFTWARE.

Except as contained in this notice, the name of a copyright holder shall
not be used in advertising or otherwise to promote the sale, use or other
dealings in these Data Files or Software without prior written
authorization of the copyright holder.

SPDX-License-Identifier: Unicode-3.0
*/

package detect

import "unicode"

// pythonIsDigit implements the Python 3.11 source policy's str.isdigit().
// Unlike unicode.IsDigit, it includes Numeric_Type=Digit as well as Decimal,
// and it does not change when the Go toolchain updates its Unicode tables.
func pythonIsDigit(r rune) bool {
	return unicode.Is(&pythonDigitTable, r)
}

// DerivedNumericType-14.0.0.txt: © 2021 Unicode®, Inc.
// Unicode and the Unicode Logo are registered trademarks of Unicode, Inc.
// Data source: Unicode DerivedNumericType 14.0.0.
// The sorted Decimal and Digit ranges contain 660 and 128 code points,
// respectively; Numeric_Type=Numeric alone does not qualify.
var pythonDigitTable = unicode.RangeTable{
	R16: []unicode.Range16{
		{Lo: 0x0030, Hi: 0x0039, Stride: 1},
		{Lo: 0x00B2, Hi: 0x00B3, Stride: 1},
		{Lo: 0x00B9, Hi: 0x00B9, Stride: 1},
		{Lo: 0x0660, Hi: 0x0669, Stride: 1},
		{Lo: 0x06F0, Hi: 0x06F9, Stride: 1},
		{Lo: 0x07C0, Hi: 0x07C9, Stride: 1},
		{Lo: 0x0966, Hi: 0x096F, Stride: 1},
		{Lo: 0x09E6, Hi: 0x09EF, Stride: 1},
		{Lo: 0x0A66, Hi: 0x0A6F, Stride: 1},
		{Lo: 0x0AE6, Hi: 0x0AEF, Stride: 1},
		{Lo: 0x0B66, Hi: 0x0B6F, Stride: 1},
		{Lo: 0x0BE6, Hi: 0x0BEF, Stride: 1},
		{Lo: 0x0C66, Hi: 0x0C6F, Stride: 1},
		{Lo: 0x0CE6, Hi: 0x0CEF, Stride: 1},
		{Lo: 0x0D66, Hi: 0x0D6F, Stride: 1},
		{Lo: 0x0DE6, Hi: 0x0DEF, Stride: 1},
		{Lo: 0x0E50, Hi: 0x0E59, Stride: 1},
		{Lo: 0x0ED0, Hi: 0x0ED9, Stride: 1},
		{Lo: 0x0F20, Hi: 0x0F29, Stride: 1},
		{Lo: 0x1040, Hi: 0x1049, Stride: 1},
		{Lo: 0x1090, Hi: 0x1099, Stride: 1},
		{Lo: 0x1369, Hi: 0x1371, Stride: 1},
		{Lo: 0x17E0, Hi: 0x17E9, Stride: 1},
		{Lo: 0x1810, Hi: 0x1819, Stride: 1},
		{Lo: 0x1946, Hi: 0x194F, Stride: 1},
		{Lo: 0x19D0, Hi: 0x19D9, Stride: 1},
		{Lo: 0x19DA, Hi: 0x19DA, Stride: 1},
		{Lo: 0x1A80, Hi: 0x1A89, Stride: 1},
		{Lo: 0x1A90, Hi: 0x1A99, Stride: 1},
		{Lo: 0x1B50, Hi: 0x1B59, Stride: 1},
		{Lo: 0x1BB0, Hi: 0x1BB9, Stride: 1},
		{Lo: 0x1C40, Hi: 0x1C49, Stride: 1},
		{Lo: 0x1C50, Hi: 0x1C59, Stride: 1},
		{Lo: 0x2070, Hi: 0x2070, Stride: 1},
		{Lo: 0x2074, Hi: 0x2079, Stride: 1},
		{Lo: 0x2080, Hi: 0x2089, Stride: 1},
		{Lo: 0x2460, Hi: 0x2468, Stride: 1},
		{Lo: 0x2474, Hi: 0x247C, Stride: 1},
		{Lo: 0x2488, Hi: 0x2490, Stride: 1},
		{Lo: 0x24EA, Hi: 0x24EA, Stride: 1},
		{Lo: 0x24F5, Hi: 0x24FD, Stride: 1},
		{Lo: 0x24FF, Hi: 0x24FF, Stride: 1},
		{Lo: 0x2776, Hi: 0x277E, Stride: 1},
		{Lo: 0x2780, Hi: 0x2788, Stride: 1},
		{Lo: 0x278A, Hi: 0x2792, Stride: 1},
		{Lo: 0xA620, Hi: 0xA629, Stride: 1},
		{Lo: 0xA8D0, Hi: 0xA8D9, Stride: 1},
		{Lo: 0xA900, Hi: 0xA909, Stride: 1},
		{Lo: 0xA9D0, Hi: 0xA9D9, Stride: 1},
		{Lo: 0xA9F0, Hi: 0xA9F9, Stride: 1},
		{Lo: 0xAA50, Hi: 0xAA59, Stride: 1},
		{Lo: 0xABF0, Hi: 0xABF9, Stride: 1},
		{Lo: 0xFF10, Hi: 0xFF19, Stride: 1},
	},
	R32: []unicode.Range32{
		{Lo: 0x104A0, Hi: 0x104A9, Stride: 1},
		{Lo: 0x10A40, Hi: 0x10A43, Stride: 1},
		{Lo: 0x10D30, Hi: 0x10D39, Stride: 1},
		{Lo: 0x10E60, Hi: 0x10E68, Stride: 1},
		{Lo: 0x11052, Hi: 0x1105A, Stride: 1},
		{Lo: 0x11066, Hi: 0x1106F, Stride: 1},
		{Lo: 0x110F0, Hi: 0x110F9, Stride: 1},
		{Lo: 0x11136, Hi: 0x1113F, Stride: 1},
		{Lo: 0x111D0, Hi: 0x111D9, Stride: 1},
		{Lo: 0x112F0, Hi: 0x112F9, Stride: 1},
		{Lo: 0x11450, Hi: 0x11459, Stride: 1},
		{Lo: 0x114D0, Hi: 0x114D9, Stride: 1},
		{Lo: 0x11650, Hi: 0x11659, Stride: 1},
		{Lo: 0x116C0, Hi: 0x116C9, Stride: 1},
		{Lo: 0x11730, Hi: 0x11739, Stride: 1},
		{Lo: 0x118E0, Hi: 0x118E9, Stride: 1},
		{Lo: 0x11950, Hi: 0x11959, Stride: 1},
		{Lo: 0x11C50, Hi: 0x11C59, Stride: 1},
		{Lo: 0x11D50, Hi: 0x11D59, Stride: 1},
		{Lo: 0x11DA0, Hi: 0x11DA9, Stride: 1},
		{Lo: 0x16A60, Hi: 0x16A69, Stride: 1},
		{Lo: 0x16AC0, Hi: 0x16AC9, Stride: 1},
		{Lo: 0x16B50, Hi: 0x16B59, Stride: 1},
		{Lo: 0x1D7CE, Hi: 0x1D7FF, Stride: 1},
		{Lo: 0x1E140, Hi: 0x1E149, Stride: 1},
		{Lo: 0x1E2F0, Hi: 0x1E2F9, Stride: 1},
		{Lo: 0x1E950, Hi: 0x1E959, Stride: 1},
		{Lo: 0x1F100, Hi: 0x1F10A, Stride: 1},
		{Lo: 0x1FBF0, Hi: 0x1FBF9, Stride: 1},
	},
	LatinOffset: 3,
}
