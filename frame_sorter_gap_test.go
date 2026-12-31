package quic

import (
	"fmt"
	"math/rand/v2"
	"testing"

	"github.com/nfltr/quic-go/internal/protocol"
	list "github.com/nfltr/quic-go/internal/utils/linkedlist"

	"github.com/stretchr/testify/require"
)

// walkStartGap finds the gap from the front alone.
func walkStartGap(s *frameSorter, offset protocol.ByteCount) (*list.Element[byteInterval], bool) {
	for gap := s.gaps.Front(); gap != nil; gap = gap.Next() {
		if offset <= gap.Value.End {
			return gap, offset >= gap.Value.Start
		}
	}
	panic("no gap found")
}

// requireSameStartGap compares findStartGap with the walk at every border of
// every gap, and beside it. No two gaps touch, or both would hold an offset.
func requireSameStartGap(t *testing.T, s *frameSorter) {
	t.Helper()
	for gap := s.gaps.Front(); gap != nil; gap = gap.Next() {
		if next := gap.Next(); next != nil {
			require.Less(t, gap.Value.End, next.Value.Start, "two gaps touch")
		}
		for _, border := range []protocol.ByteCount{gap.Value.Start, gap.Value.End} {
			for offset := max(border-1, 0); offset <= min(border+1, protocol.MaxByteCount); offset++ {
				want, wantIn := walkStartGap(s, offset)
				got, in := s.findStartGap(offset)
				if got != want || in != wantIn {
					t.Fatalf("offset %d: gap %v, %t; the walk finds %v, %t", offset, got.Value, in, want.Value, wantIn)
				}
			}
		}
	}
}

func TestFrameSorterStartGapAsTheWalk(t *testing.T) {
	seed := rand.Uint64()
	t.Logf("seed %d", seed)
	r := rand.New(rand.NewPCG(seed, 0))

	t.Run("random gap lists", func(t *testing.T) {
		for range 500 {
			s := newFrameSorter()
			s.gaps.Remove(s.gaps.Front())
			var pos protocol.ByteCount
			for range r.IntN(20) {
				start := pos + protocol.ByteCount(r.IntN(3))
				end := start + 1 + protocol.ByteCount(r.IntN(3))
				s.gaps.PushBack(byteInterval{Start: start, End: end})
				pos = end + 1
			}
			s.gaps.PushBack(byteInterval{Start: pos, End: protocol.MaxByteCount})
			requireSameStartGap(t, s)
		}
	})

	t.Run("the gaps of random frames", func(t *testing.T) {
		for range 200 {
			s := newFrameSorter()
			for range 40 { // overlapping, repeated, out of order
				require.NoError(t, s.Push(make([]byte, 1+r.IntN(12)), protocol.ByteCount(r.IntN(150)), nil))
				if r.IntN(4) == 0 {
					s.Pop()
				}
				requireSameStartGap(t, s)
			}
		}
	})
}

// New data behind the gaps that a lossy path leaves.
func BenchmarkFrameSorterPushBehindGaps(b *testing.B) {
	for _, gaps := range []int{0, 10, 100, 900} {
		b.Run(fmt.Sprintf("%d gaps", gaps), func(b *testing.B) {
			const size = 1200
			s := newFrameSorter()
			data := make([]byte, size)
			for i := range gaps {
				require.NoError(b, s.Push(data, protocol.ByteCount(2*i+1)*size, nil))
			}
			offset := protocol.ByteCount(2*gaps+1) * size
			b.ReportAllocs()
			for b.Loop() {
				if err := s.Push(data, offset, nil); err != nil {
					b.Fatal(err)
				}
				delete(s.queue, offset) // the queue does not grow
				offset += size
			}
		})
	}
}
