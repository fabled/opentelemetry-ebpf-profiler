// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package stackdeltatypes

import (
	"debug/elf"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/ebpf-profiler/support"
)

// decodeInline is the reference of how the eBPF native unwinder decodes the
// inline encoded SimpleUnwindInfo.
func decodeInline(arch elf.Machine, value uint16) SimpleUnwindInfo {
	if arch == elf.EM_AARCH64 {
		param := int32(value&support.DeltaInlineARM64ParamMask) << support.DeltaInlineARM64ParamShift
		form := (value & support.DeltaValueMask) >> support.DeltaInlineARM64FormShift
		switch form {
		case support.DeltaInlineARM64FormLR:
			return SimpleUnwindInfo{Param: param, Flags: support.UnwindSimpleRALR}
		case support.DeltaInlineARM64FormFrameSP:
			return SimpleUnwindInfo{Param: param, AuxParam: int16(8 - param),
				Flags: support.UnwindSimpleFrame}
		default:
			return SimpleUnwindInfo{Param: param, AuxParam: -8,
				Flags: support.UnwindSimpleFrame}
		}
	}
	simple := SimpleUnwindInfo{
		Param: int32(value&support.DeltaInlineX86ParamMask) << support.DeltaInlineX86ParamShift,
	}
	if value&support.DeltaInlineX86FP != 0 {
		simple.AuxParam = -16
	}
	return simple
}

func TestEncodeSimple(t *testing.T) {
	sp, fp, cfa := support.UnwindRegSp, support.UnwindRegFp, support.UnwindRegCfa
	lr := support.UnwindRegLr

	tests := map[string]struct {
		arch   elf.Machine
		info   UnwindInfo
		simple SimpleUnwindInfo
		// inline is true if the unwind info is expected to be inline encoded
		inline bool
		// complex is true if the unwind info cannot be expressed as SimpleUnwindInfo
		complex bool
	}{
		"x86 sp, fp unchanged": {
			arch:   elf.EM_X86_64,
			info:   UnwindInfo{BaseReg: sp, Param: 8},
			simple: SimpleUnwindInfo{Param: 8},
			inline: true,
		},
		"x86 sp, fp at cfa-16": {
			arch:   elf.EM_X86_64,
			info:   UnwindInfo{BaseReg: sp, Param: 0xfff8, AuxBaseReg: cfa, AuxParam: -16},
			simple: SimpleUnwindInfo{Param: 0xfff8, AuxParam: -16},
			inline: true,
		},
		"x86 sp, frame too large for inline": {
			arch:   elf.EM_X86_64,
			info:   UnwindInfo{BaseReg: sp, Param: 0x10000, AuxBaseReg: cfa, AuxParam: -16},
			simple: SimpleUnwindInfo{Param: 0x10000, AuxParam: -16},
		},
		"x86 sp, fp at cfa-48": {
			arch:   elf.EM_X86_64,
			info:   UnwindInfo{BaseReg: sp, Param: 0x38, AuxBaseReg: cfa, AuxParam: -48},
			simple: SimpleUnwindInfo{Param: 0x38, AuxParam: -48},
		},
		"x86 frame pointer": {
			arch: elf.EM_X86_64,
			info: UnwindInfo{BaseReg: fp, Param: 16, AuxBaseReg: cfa, AuxParam: -16},
			simple: SimpleUnwindInfo{Param: 16, AuxParam: -16,
				Flags: support.UnwindSimpleBaseFP},
		},
		"x86 fp, fp relative to fp": {
			arch: elf.EM_X86_64,
			info: UnwindInfo{BaseReg: fp, Param: 16, AuxBaseReg: fp, AuxParam: 0},
			simple: SimpleUnwindInfo{Param: 16, AuxParam: -16,
				Flags: support.UnwindSimpleBaseFP},
		},
		"x86 negative param": {
			arch:   elf.EM_X86_64,
			info:   UnwindInfo{BaseReg: sp, Param: -8},
			simple: SimpleUnwindInfo{Param: -8},
		},
		"x86 fp read from cfa+0 is not expressible": {
			arch:    elf.EM_X86_64,
			info:    UnwindInfo{BaseReg: sp, Param: 8, AuxBaseReg: cfa},
			complex: true,
		},
		"x86 sp, fp relative to fp": {
			arch:    elf.EM_X86_64,
			info:    UnwindInfo{BaseReg: sp, Param: 8, AuxBaseReg: fp},
			complex: true,
		},
		"x86 deref": {
			arch: elf.EM_X86_64,
			info: UnwindInfo{Flags: support.UnwindFlagDerefCfa, BaseReg: sp, Param: 0x18,
				AuxBaseReg: cfa, AuxParam: -24},
			complex: true,
		},
		"x86 leaf only register": {
			arch: elf.EM_X86_64,
			info: UnwindInfo{Flags: support.UnwindFlagLeafOnly,
				BaseReg: support.UnwindRegX86RAX, Param: 8},
			complex: true,
		},
		"x86 ra in register": {
			arch:    elf.EM_X86_64,
			info:    UnwindInfo{BaseReg: sp | support.UnwindRegX86RDI<<4, Param: 8},
			complex: true,
		},
		"x86 fp offset out of range": {
			arch:    elf.EM_X86_64,
			info:    UnwindInfo{BaseReg: sp, Param: 0x10000, AuxBaseReg: cfa, AuxParam: -0x10000},
			complex: true,
		},
		"arm64 entry": {
			arch:   elf.EM_AARCH64,
			info:   UnwindInfoLR,
			simple: SimpleUnwindInfo{Flags: support.UnwindSimpleRALR},
			inline: true,
		},
		"arm64 sp, ra in lr": {
			arch:   elf.EM_AARCH64,
			info:   UnwindInfo{BaseReg: sp, Param: 0xfff0, AuxBaseReg: lr},
			simple: SimpleUnwindInfo{Param: 0xfff0, Flags: support.UnwindSimpleRALR},
			inline: true,
		},
		"arm64 frame record at sp": {
			arch: elf.EM_AARCH64,
			info: UnwindInfo{Flags: support.UnwindFlagFrame, BaseReg: sp, Param: 0x30,
				AuxBaseReg: cfa, AuxParam: -0x28},
			simple: SimpleUnwindInfo{Param: 0x30, AuxParam: -0x28,
				Flags: support.UnwindSimpleFrame},
			inline: true,
		},
		"arm64 frame record at cfa-16": {
			arch: elf.EM_AARCH64,
			info: UnwindInfo{Flags: support.UnwindFlagFrame, BaseReg: sp, Param: 0x30,
				AuxBaseReg: cfa, AuxParam: -8},
			simple: SimpleUnwindInfo{Param: 0x30, AuxParam: -8,
				Flags: support.UnwindSimpleFrame},
			inline: true,
		},
		"arm64 frame record in the middle": {
			arch: elf.EM_AARCH64,
			info: UnwindInfo{Flags: support.UnwindFlagFrame, BaseReg: sp, Param: 0x30,
				AuxBaseReg: cfa, AuxParam: -0x18},
			simple: SimpleUnwindInfo{Param: 0x30, AuxParam: -0x18,
				Flags: support.UnwindSimpleFrame},
		},
		"arm64 fp based frame": {
			arch: elf.EM_AARCH64,
			info: UnwindInfo{Flags: support.UnwindFlagFrame, BaseReg: fp, Param: 0x20,
				AuxBaseReg: cfa, AuxParam: -0x18},
			simple: SimpleUnwindInfo{Param: 0x20, AuxParam: -0x18,
				Flags: support.UnwindSimpleBaseFP | support.UnwindSimpleFrame},
		},
		"arm64 go: ra at sp": {
			arch:   elf.EM_AARCH64,
			info:   UnwindInfo{BaseReg: sp, Param: 0x40, AuxBaseReg: sp},
			simple: SimpleUnwindInfo{Param: 0x40, AuxParam: -0x40},
		},
		"arm64 synthetic: ra at fp+8": {
			arch: elf.EM_AARCH64,
			info: UnwindInfo{BaseReg: fp, Param: 0x50, AuxBaseReg: fp, AuxParam: 8},
			simple: SimpleUnwindInfo{Param: 0x50, AuxParam: -0x48,
				Flags: support.UnwindSimpleBaseFP},
		},
		"arm64 param not aligned for inline": {
			arch:   elf.EM_AARCH64,
			info:   UnwindInfo{BaseReg: sp, Param: 0x28, AuxBaseReg: lr},
			simple: SimpleUnwindInfo{Param: 0x28, Flags: support.UnwindSimpleRALR},
		},
		"arm64 frame too large for inline": {
			arch:   elf.EM_AARCH64,
			info:   UnwindInfo{BaseReg: sp, Param: 0x10000, AuxBaseReg: lr},
			simple: SimpleUnwindInfo{Param: 0x10000, Flags: support.UnwindSimpleRALR},
		},
		"arm64 ra offset out of range": {
			arch: elf.EM_AARCH64,
			info: UnwindInfo{BaseReg: sp, Param: 0x20000, AuxBaseReg: cfa,
				AuxParam: -0x10000},
			complex: true,
		},
		"arm64 no ra rule": {
			arch:    elf.EM_AARCH64,
			info:    UnwindInfo{BaseReg: sp, Param: 0x10},
			complex: true,
		},
		"arm64 leaf only": {
			arch: elf.EM_AARCH64,
			info: UnwindInfo{Flags: support.UnwindFlagLeafOnly, BaseReg: sp, Param: 0x10,
				AuxBaseReg: lr},
			complex: true,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			encoder := NewEncoder(test.arch)
			simple, ok := encoder.Simple(test.info)
			require.Equal(t, !test.complex, ok)
			if !ok {
				return
			}
			assert.Equal(t, test.simple, simple)

			value, ok := encoder.Inline(simple)
			require.Equal(t, test.inline, ok)
			if !ok {
				return
			}
			assert.Equal(t, uint16(support.DeltaTypeInline), value&support.DeltaTypeMask)
			assert.Equal(t, simple, decodeInline(test.arch, value))
		})
	}
}

func TestEncodeMerge(t *testing.T) {
	sp, cfa, lr := support.UnwindRegSp, support.UnwindRegCfa, support.UnwindRegLr
	x86sp := func(param, fpOffs int32) UnwindInfo {
		info := UnwindInfo{BaseReg: sp, Param: param}
		if fpOffs != 0 {
			info.AuxBaseReg = cfa
			info.AuxParam = fpOffs
		}
		return info
	}
	arm64frame := UnwindInfo{Flags: support.UnwindFlagFrame, BaseReg: sp, Param: 0x30,
		AuxBaseReg: cfa, AuxParam: -0x28}

	tests := map[string]struct {
		arch        elf.Machine
		delta, next StackDelta
		merged      SimpleUnwindInfo
		ok          bool
	}{
		"x86 one byte push": {
			arch:   elf.EM_X86_64,
			delta:  StackDelta{Offset: 0x10, Info: x86sp(8, 0)},
			next:   StackDelta{Offset: 0x11, Info: x86sp(16, 0)},
			merged: SimpleUnwindInfo{Param: 8, Merge: support.UnwindMergeAdd},
			ok:     true,
		},
		"x86 two byte pop": {
			arch:   elf.EM_X86_64,
			delta:  StackDelta{Offset: 0x10, Info: x86sp(0x28, -16)},
			next:   StackDelta{Offset: 0x12, Info: x86sp(0x20, -16)},
			merged: SimpleUnwindInfo{Param: 0x28, AuxParam: -16, Merge: support.UnwindMergeSub},
			ok:     true,
		},
		"x86 too far": {
			arch:  elf.EM_X86_64,
			delta: StackDelta{Offset: 0x10, Info: x86sp(8, 0)},
			next:  StackDelta{Offset: 0x13, Info: x86sp(16, 0)},
		},
		"x86 fp rule changes": {
			arch:  elf.EM_X86_64,
			delta: StackDelta{Offset: 0x10, Info: x86sp(8, 0)},
			next:  StackDelta{Offset: 0x11, Info: x86sp(16, -16)},
		},
		"x86 large stack adjustment": {
			arch:  elf.EM_X86_64,
			delta: StackDelta{Offset: 0x10, Info: x86sp(8, 0)},
			next:  StackDelta{Offset: 0x12, Info: x86sp(0x28, 0)},
		},
		"x86 command": {
			arch:  elf.EM_X86_64,
			delta: StackDelta{Offset: 0x10, Info: UnwindInfoStop},
			next:  StackDelta{Offset: 0x11, Info: x86sp(16, 0)},
		},
		"arm64 entry and frame setup": {
			arch:  elf.EM_AARCH64,
			delta: StackDelta{Offset: 0x10, Info: UnwindInfoLR},
			next:  StackDelta{Offset: 0x14, Info: arm64frame},
			merged: SimpleUnwindInfo{Param: 0x30, AuxParam: -0x28,
				Flags: support.UnwindSimpleFrame, Merge: support.UnwindMergeEntry1},
			ok: true,
		},
		"arm64 entry of two instructions": {
			arch:  elf.EM_AARCH64,
			delta: StackDelta{Offset: 0x10, Info: UnwindInfoLR},
			next: StackDelta{Offset: 0x18,
				Info: UnwindInfo{BaseReg: sp, Param: 0x40, AuxBaseReg: lr}},
			merged: SimpleUnwindInfo{Param: 0x40, Flags: support.UnwindSimpleRALR,
				Merge: support.UnwindMergeEntry2},
			ok: true,
		},
		"arm64 entry too long": {
			arch:  elf.EM_AARCH64,
			delta: StackDelta{Offset: 0x10, Info: UnwindInfoLR},
			next:  StackDelta{Offset: 0x1c, Info: arm64frame},
		},
		"arm64 not entry": {
			arch:  elf.EM_AARCH64,
			delta: StackDelta{Offset: 0x10, Info: arm64frame},
			next:  StackDelta{Offset: 0x14, Info: UnwindInfoLR},
		},
		"arm64 command": {
			arch:  elf.EM_AARCH64,
			delta: StackDelta{Offset: 0x10, Info: UnwindInfoLR},
			next:  StackDelta{Offset: 0x14, Info: UnwindInfoFramePointer},
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			merged, ok := NewEncoder(test.arch).Merge(test.delta, test.next)
			require.Equal(t, test.ok, ok)
			assert.Equal(t, test.merged, merged)
		})
	}
}
