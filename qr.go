package main

import (
	"errors"
	"strings"
)

// Pure-Go ISO/IEC 18004 QR Code encoder (Byte mode, ECC Level M, Versions 1-16).
type qrVersionSpec struct {
	version int
	ecPer   int
	g1Count int
	g1Data  int
	g2Count int
	g2Data  int
	align   []int
}

var qrSpecsM = []qrVersionSpec{
	{1, 10, 1, 16, 0, 0, nil},
	{2, 16, 1, 28, 0, 0, []int{6, 18}},
	{3, 26, 1, 44, 0, 0, []int{6, 22}},
	{4, 18, 2, 32, 0, 0, []int{6, 26}},
	{5, 24, 2, 43, 0, 0, []int{6, 30}},
	{6, 16, 4, 27, 0, 0, []int{6, 34}},
	{7, 18, 4, 31, 0, 0, []int{6, 22, 38}},
	{8, 22, 2, 38, 2, 39, []int{6, 24, 42}},
	{9, 22, 3, 36, 2, 37, []int{6, 26, 46}},
	{10, 26, 4, 43, 1, 44, []int{6, 28, 50}},
	{11, 30, 1, 50, 4, 51, []int{6, 30, 54}},
	{12, 22, 6, 36, 2, 37, []int{6, 32, 58}},
	{13, 22, 8, 37, 1, 38, []int{6, 34, 62}},
	{14, 24, 4, 40, 5, 41, []int{6, 26, 46, 66}},
	{15, 24, 5, 41, 5, 42, []int{6, 26, 48, 70}},
	{16, 28, 7, 45, 3, 46, []int{6, 26, 50, 74}},
}

func (s qrVersionSpec) size() int      { return 17 + 4*s.version }
func (s qrVersionSpec) dataTotal() int { return s.g1Count*s.g1Data + s.g2Count*s.g2Data }

func qrGFMul(a, b byte) byte {
	var p byte
	for i := 0; i < 8; i++ {
		if b&1 != 0 {
			p ^= a
		}
		hi := a & 0x80
		a <<= 1
		if hi != 0 {
			a ^= 0x1d
		}
		b >>= 1
	}
	return p
}

func qrRSRemainder(data []byte, ecLen int) []byte {
	gen := make([]byte, ecLen+1)
	gen[0] = 1
	root := byte(1)
	for i := 0; i < ecLen; i++ {
		for j := i + 1; j > 0; j-- {
			gen[j] ^= qrGFMul(gen[j-1], root)
		}
		root = qrGFMul(root, 2)
	}
	rem := make([]byte, ecLen)
	for _, b := range data {
		factor := b ^ rem[0]
		copy(rem, rem[1:])
		rem[ecLen-1] = 0
		if factor != 0 {
			for i := 0; i < ecLen; i++ {
				rem[i] ^= qrGFMul(gen[i+1], factor)
			}
		}
	}
	return rem
}

type qrBits struct {
	buf  []byte
	bits int
}

func (b *qrBits) append(val, n int) {
	for i := n - 1; i >= 0; i-- {
		if b.bits%8 == 0 {
			b.buf = append(b.buf, 0)
		}
		if (val>>i)&1 != 0 {
			b.buf[len(b.buf)-1] |= 1 << (7 - b.bits%8)
		}
		b.bits++
	}
}

func qrSelectSpec(n int) (qrVersionSpec, error) {
	for _, s := range qrSpecsM {
		countBits := 8
		if s.version >= 10 {
			countBits = 16
		}
		if 4+countBits+8*n <= s.dataTotal()*8 {
			return s, nil
		}
	}
	return qrVersionSpec{}, errors.New("二维码内容过长，请直接复制链接或下载 JSON")
}

func qrBuildCodewords(data []byte, s qrVersionSpec) []byte {
	var bb qrBits
	bb.append(0x4, 4) // Byte mode
	if s.version >= 10 {
		bb.append(len(data), 16)
	} else {
		bb.append(len(data), 8)
	}
	for _, c := range data {
		bb.append(int(c), 8)
	}
	capBits := s.dataTotal() * 8
	term := capBits - bb.bits
	if term > 4 {
		term = 4
	}
	bb.append(0, term)
	if rem := bb.bits % 8; rem != 0 {
		bb.append(0, 8-rem)
	}
	pad := [2]int{0xec, 0x11}
	for i := 0; len(bb.buf) < s.dataTotal(); i++ {
		bb.append(pad[i%2], 8)
	}

	numBlocks := s.g1Count + s.g2Count
	dataBlocks := make([][]byte, 0, numBlocks)
	ecBlocks := make([][]byte, 0, numBlocks)
	off := 0
	maxData := s.g1Data
	if s.g2Count > 0 && s.g2Data > maxData {
		maxData = s.g2Data
	}
	for i := 0; i < s.g1Count; i++ {
		blk := bb.buf[off : off+s.g1Data]
		off += s.g1Data
		dataBlocks = append(dataBlocks, blk)
		ecBlocks = append(ecBlocks, qrRSRemainder(blk, s.ecPer))
	}
	for i := 0; i < s.g2Count; i++ {
		blk := bb.buf[off : off+s.g2Data]
		off += s.g2Data
		dataBlocks = append(dataBlocks, blk)
		ecBlocks = append(ecBlocks, qrRSRemainder(blk, s.ecPer))
	}

	out := make([]byte, 0, s.dataTotal()+numBlocks*s.ecPer)
	for i := 0; i < maxData; i++ {
		for _, blk := range dataBlocks {
			if i < len(blk) {
				out = append(out, blk[i])
			}
		}
	}
	for i := 0; i < s.ecPer; i++ {
		for _, ec := range ecBlocks {
			out = append(out, ec[i])
		}
	}
	return out
}

func qrDrawFinder(grid, fn [][]bool, r, c int) {
	n := len(grid)
	for dr := -1; dr <= 7; dr++ {
		for dc := -1; dc <= 7; dc++ {
			rr, cc := r+dr, c+dc
			if rr < 0 || rr >= n || cc < 0 || cc >= n {
				continue
			}
			fn[rr][cc] = true
			if dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6 {
				dark := dr == 0 || dr == 6 || dc == 0 || dc == 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4)
				grid[rr][cc] = dark
			} else {
				grid[rr][cc] = false
			}
		}
	}
}

func qrDrawAlign(grid, fn [][]bool, r, c int) {
	for dr := -2; dr <= 2; dr++ {
		for dc := -2; dc <= 2; dc++ {
			fn[r+dr][c+dc] = true
			grid[r+dr][c+dc] = dr == -2 || dr == 2 || dc == -2 || dc == 2 || (dr == 0 && dc == 0)
		}
	}
}

func qrFormatBits(mask int) int {
	// ECC Level M indicator = 0b00
	data := mask & 7
	rem := data << 10
	for i := 14; i >= 10; i-- {
		if (rem>>i)&1 != 0 {
			rem ^= 0x537 << (i - 10)
		}
	}
	return ((data << 10) | rem) ^ 0x5412
}

func qrVersionBits(version int) int {
	rem := version << 12
	for i := 17; i >= 12; i-- {
		if (rem>>i)&1 != 0 {
			rem ^= 0x1f25 << (i - 12)
		}
	}
	return (version << 12) | rem
}

func qrApplyFormat(grid, fn [][]bool, mask int) {
	n := len(grid)
	bits := qrFormatBits(mask)
	bit := func(idx int) bool { return (bits>>idx)&1 != 0 }
	c1 := [15][2]int{
		{0, 8}, {1, 8}, {2, 8}, {3, 8}, {4, 8}, {5, 8}, {7, 8}, {8, 8},
		{8, 7}, {8, 5}, {8, 4}, {8, 3}, {8, 2}, {8, 1}, {8, 0},
	}
	for i, p := range c1 {
		fn[p[0]][p[1]] = true
		grid[p[0]][p[1]] = bit(i)
	}
	for i := 0; i < 8; i++ {
		fn[8][n-1-i] = true
		grid[8][n-1-i] = bit(i)
	}
	for i := 8; i < 15; i++ {
		fn[n-15+i][8] = true
		grid[n-15+i][8] = bit(i)
	}
	fn[n-8][8] = true
	grid[n-8][8] = true
}

func qrApplyVersion(grid, fn [][]bool, version int) {
	if version < 7 {
		return
	}
	n := len(grid)
	bits := qrVersionBits(version)
	for i := 0; i < 18; i++ {
		dark := (bits>>i)&1 != 0
		a := n - 11 + i%3
		b := i / 3
		fn[a][b] = true
		grid[a][b] = dark
		fn[b][a] = true
		grid[b][a] = dark
	}
}

func qrMaskBit(mask, r, c int) bool {
	switch mask {
	case 0:
		return (r+c)%2 == 0
	case 1:
		return r%2 == 0
	case 2:
		return c%3 == 0
	case 3:
		return (r+c)%3 == 0
	case 4:
		return (r/2+c/3)%2 == 0
	case 5:
		return (r*c)%2+(r*c)%3 == 0
	case 6:
		return ((r*c)%2+(r*c)%3)%2 == 0
	default:
		return ((r+c)%2+(r*c)%3)%2 == 0
	}
}

func qrPenalty(grid [][]bool) int {
	n := len(grid)
	score := 0
	for r := 0; r < n; r++ {
		run := 1
		for c := 1; c < n; c++ {
			if grid[r][c] == grid[r][c-1] {
				run++
			} else {
				if run >= 5 {
					score += run - 2
				}
				run = 1
			}
		}
		if run >= 5 {
			score += run - 2
		}
	}
	for c := 0; c < n; c++ {
		run := 1
		for r := 1; r < n; r++ {
			if grid[r][c] == grid[r-1][c] {
				run++
			} else {
				if run >= 5 {
					score += run - 2
				}
				run = 1
			}
		}
		if run >= 5 {
			score += run - 2
		}
	}
	dark := 0
	for r := 0; r < n; r++ {
		for c := 0; c < n; c++ {
			if grid[r][c] {
				dark++
			}
			if r+1 < n && c+1 < n && grid[r][c] == grid[r][c+1] && grid[r][c] == grid[r+1][c] && grid[r][c] == grid[r+1][c+1] {
				score += 3
			}
		}
	}
	k := (dark*20 - n*n*10) / (n * n)
	if k < 0 {
		k = -k
	}
	score += k * 10
	return score
}

func encodeQR(content string) ([]string, error) {
	data := []byte(content)
	if len(data) == 0 {
		return nil, errors.New("二维码内容不能为空")
	}
	spec, err := qrSelectSpec(len(data))
	if err != nil {
		return nil, err
	}
	n := spec.size()
	base := make([][]bool, n)
	fn := make([][]bool, n)
	for i := range base {
		base[i] = make([]bool, n)
		fn[i] = make([]bool, n)
	}
	qrDrawFinder(base, fn, 0, 0)
	qrDrawFinder(base, fn, 0, n-7)
	qrDrawFinder(base, fn, n-7, 0)
	// Draw alignment patterns before timing lines, skipping only the 3 finder regions.
	// In QR versions >= 7, alignment patterns at (6, c) and (r, 6) intentionally sit on timing lines.
	for _, r := range spec.align {
		for _, c := range spec.align {
			if (r <= 8 && c <= 8) || (r <= 8 && c >= n-9) || (r >= n-9 && c <= 8) {
				continue
			}
			qrDrawAlign(base, fn, r, c)
		}
	}
	for i := 8; i < n-8; i++ {
		if !fn[6][i] {
			fn[6][i] = true
			base[6][i] = i%2 == 0
		}
		if !fn[i][6] {
			fn[i][6] = true
			base[i][6] = i%2 == 0
		}
	}
	qrApplyFormat(base, fn, 0)
	qrApplyVersion(base, fn, spec.version)

	cw := qrBuildCodewords(data, spec)
	bitIdx := 0
	totalBits := len(cw) * 8
	up := true
	for col := n - 1; col >= 1; col -= 2 {
		if col == 6 {
			col = 5
		}
		for step := 0; step < n; step++ {
			r := step
			if up {
				r = n - 1 - step
			}
			for dc := 0; dc < 2; dc++ {
				c := col - dc
				if fn[r][c] {
					continue
				}
				if bitIdx < totalBits {
					base[r][c] = (cw[bitIdx/8]>>(7-bitIdx%8))&1 != 0
					bitIdx++
				}
			}
		}
		up = !up
	}

	var best [][]bool
	bestScore := 1 << 30
	for mask := 0; mask < 8; mask++ {
		cand := make([][]bool, n)
		for r := 0; r < n; r++ {
			cand[r] = make([]bool, n)
			for c := 0; c < n; c++ {
				v := base[r][c]
				if !fn[r][c] && qrMaskBit(mask, r, c) {
					v = !v
				}
				cand[r][c] = v
			}
		}
		qrApplyFormat(cand, fn, mask)
		if sc := qrPenalty(cand); sc < bestScore {
			bestScore = sc
			best = cand
		}
	}

	rows := make([]string, n)
	var sb strings.Builder
	for r := 0; r < n; r++ {
		sb.Reset()
		sb.Grow(n)
		for c := 0; c < n; c++ {
			if best[r][c] {
				sb.WriteByte('1')
			} else {
				sb.WriteByte('0')
			}
		}
		rows[r] = sb.String()
	}
	return rows, nil
}
