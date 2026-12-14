// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package stackdeltatypes // import "go.opentelemetry.io/ebpf-profiler/nativeunwind/stackdeltatypes"

import (
	"debug/elf"
	"math"
	"runtime"

	"go.opentelemetry.io/ebpf-profiler/support"
)

// SimpleUnwindInfo is the compact form of the UnwindInfo for the common unwind rules.
type SimpleUnwindInfo = support.SimpleUnwindInfo

// Encoder converts UnwindInfo to the forms the eBPF native unwinder uses. The
// encoding of the unwind rules depends on the machine architecture.
type Encoder struct {
	arch elf.Machine
}

// NewEncoder returns the Encoder for the given machine architecture. The unwind
// rules of an unsupported architecture are not encodable.
func NewEncoder(arch elf.Machine) Encoder {
	return Encoder{arch: arch}
}

// NativeEncoder returns the Encoder for the architecture of this process.
func NativeEncoder() Encoder {
	switch runtime.GOARCH {
	case "amd64":
		return NewEncoder(elf.EM_X86_64)
	case "arm64":
		return NewEncoder(elf.EM_AARCH64)
	default:
		return NewEncoder(elf.EM_NONE)
	}
}

// Simple converts the UnwindInfo to SimpleUnwindInfo if it can express the unwind rule.
func (e Encoder) Simple(info UnwindInfo) (SimpleUnwindInfo, bool) {
	simple := SimpleUnwindInfo{Param: info.Param}
	switch info.BaseReg {
	case support.UnwindRegSp:
	case support.UnwindRegFp:
		simple.Flags |= support.UnwindSimpleBaseFP
	default:
		return SimpleUnwindInfo{}, false
	}

	// The auxiliary register is relative to CFA in SimpleUnwindInfo.
	var auxParam int64
	hasAux := true
	switch info.AuxBaseReg {
	case support.UnwindRegCfa:
		auxParam = int64(info.AuxParam)
	case info.BaseReg:
		auxParam = int64(info.AuxParam) - int64(info.Param)
	default:
		hasAux = false
	}
	if auxParam < math.MinInt16 || auxParam > math.MaxInt16 {
		return SimpleUnwindInfo{}, false
	}
	simple.AuxParam = int16(auxParam)

	switch e.arch {
	case elf.EM_X86_64:
		switch {
		case info.Flags != 0:
		case hasAux:
			// Zero means that FP is unchanged.
			return simple, simple.AuxParam != 0
		case info.AuxBaseReg == support.UnwindRegInvalid && info.AuxParam == 0:
			return simple, true
		}
	case elf.EM_AARCH64:
		switch {
		case info.Flags == 0 && info.AuxBaseReg == support.UnwindRegLr && info.AuxParam == 0:
			simple.Flags |= support.UnwindSimpleRALR
			return simple, true
		case info.Flags == 0 && hasAux:
			return simple, true
		case info.Flags == support.UnwindFlagFrame && hasAux:
			simple.Flags |= support.UnwindSimpleFrame
			return simple, true
		}
	}
	return SimpleUnwindInfo{}, false
}

// Inline returns the SimpleUnwindInfo encoded directly as the unwind info
// value of a stack delta if possible.
func (e Encoder) Inline(simple SimpleUnwindInfo) (uint16, bool) {
	if simple.Merge != support.UnwindMergeNone || simple.Param < 0 {
		return 0, false
	}
	value := uint32(support.DeltaTypeInline)
	param := uint32(simple.Param)

	switch e.arch {
	case elf.EM_X86_64:
		if simple.Flags != 0 ||
			param&(1<<support.DeltaInlineX86ParamShift-1) != 0 ||
			param>>support.DeltaInlineX86ParamShift > support.DeltaInlineX86ParamMask {
			return 0, false
		}
		switch simple.AuxParam {
		case 0:
		case -16:
			value |= support.DeltaInlineX86FP
		default:
			return 0, false
		}
		value |= param >> support.DeltaInlineX86ParamShift
	case elf.EM_AARCH64:
		if param&(1<<support.DeltaInlineARM64ParamShift-1) != 0 ||
			param>>support.DeltaInlineARM64ParamShift > support.DeltaInlineARM64ParamMask {
			return 0, false
		}
		var form uint32
		switch {
		case simple.Flags == support.UnwindSimpleRALR && simple.AuxParam == 0:
			form = support.DeltaInlineARM64FormLR
		case simple.Flags == support.UnwindSimpleFrame && simple.AuxParam == -8:
			form = support.DeltaInlineARM64FormFrameCFA
		case simple.Flags == support.UnwindSimpleFrame &&
			int32(simple.AuxParam) == 8-simple.Param:
			form = support.DeltaInlineARM64FormFrameSP
		default:
			return 0, false
		}
		value |= form<<support.DeltaInlineARM64FormShift |
			param>>support.DeltaInlineARM64ParamShift
	default:
		return 0, false
	}
	return uint16(value), true
}

// Merge returns the SimpleUnwindInfo that covers the two given consecutive
// stack deltas if they can be merged to one. The address distance of the
// merged deltas is not encoded: the first delta must cover exactly one
// instruction (or two on arm64), so that no valid PC is between them.
func (e Encoder) Merge(delta, next StackDelta) (SimpleUnwindInfo, bool) {
	if next.Offset <= delta.Offset {
		return SimpleUnwindInfo{}, false
	}
	addrDiff := next.Offset - delta.Offset
	first, ok := e.Simple(delta.Info)
	if !ok {
		return SimpleUnwindInfo{}, false
	}
	second, ok := e.Simple(next.Info)
	if !ok {
		return SimpleUnwindInfo{}, false
	}

	switch e.arch {
	case elf.EM_X86_64:
		// A push or pop instruction: these are one or two bytes.
		if addrDiff > 2 || first.Flags != second.Flags || first.AuxParam != second.AuxParam {
			break
		}
		switch int64(second.Param) - int64(first.Param) {
		case 8:
			first.Merge = support.UnwindMergeAdd
			return first, true
		case -8:
			first.Merge = support.UnwindMergeSub
			return first, true
		}
	case elf.EM_AARCH64:
		// The function entry rule followed by the frame setup.
		entry, _ := e.Simple(UnwindInfoLR)
		if first != entry || second == entry {
			break
		}
		switch addrDiff {
		case 4:
			second.Merge = support.UnwindMergeEntry1
			return second, true
		case 8:
			second.Merge = support.UnwindMergeEntry2
			return second, true
		}
	}
	return SimpleUnwindInfo{}, false
}

// MergedDelta is a stack delta of a basic block after merging.
type MergedDelta struct {
	// Addr is the address of the stack delta, and Info its unwind info.
	Addr uint64
	Info UnwindInfo
	// Merged is set if the following stack delta was merged to this one. Simple
	// is then the unwind info covering both, and EndAddr the address of the
	// merged delta.
	Merged  bool
	Simple  SimpleUnwindInfo
	EndAddr uint64
	// EndInfo is the unwind info in effect at the end of this stack delta: the
	// unwind info of the merged delta, or Info if nothing was merged.
	EndInfo UnwindInfo
}

// ForEachDelta calls fn for the stack deltas of the basic block after merging
// the consecutive deltas that the eBPF native unwinder can handle as one.
func (e Encoder) ForEachDelta(bb *BasicBlock, fn func(delta *MergedDelta) error) error {
	for index := 0; index < len(bb.Deltas); index++ {
		delta := bb.Deltas[index]
		merged := MergedDelta{
			Addr:    bb.Start + uint64(delta.Offset),
			Info:    delta.Info,
			EndInfo: delta.Info,
		}
		if index+1 < len(bb.Deltas) {
			// Do not merge deltas across 64kB page boundaries: the eBPF maps
			// need a single unwind info to cover the start of a page.
			next := bb.Deltas[index+1]
			nextAddr := bb.Start + uint64(next.Offset)
			if merged.Addr>>support.StackDeltaPageBits == nextAddr>>support.StackDeltaPageBits {
				if merged.Simple, merged.Merged = e.Merge(delta, next); merged.Merged {
					merged.EndAddr = nextAddr
					merged.EndInfo = next.Info
					index++
				}
			}
		}
		if err := fn(&merged); err != nil {
			return err
		}
	}
	return nil
}
