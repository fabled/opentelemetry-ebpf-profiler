// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// A command-line tool to parse stack deltas from given ELF files. This tool
// can generate statistics on number of stack deltas and how their unwind infos
// are encoded for the eBPF native unwinder, or a full listing of stack deltas
// from a file given with -target option.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"go.opentelemetry.io/ebpf-profiler/libpf"
	"go.opentelemetry.io/ebpf-profiler/libpf/pfelf"
	"go.opentelemetry.io/ebpf-profiler/nativeunwind/elfunwindinfo"
	sdtypes "go.opentelemetry.io/ebpf-profiler/nativeunwind/stackdeltatypes"
	"go.opentelemetry.io/ebpf-profiler/support"
)

var (
	target = flag.String("target", "", "The target executable to operate on.")
)

// stats is the summary of how the unwind infos get encoded for eBPF.
type stats struct {
	// seenSimple and seenComplex are the unique unwind infos needing an
	// entry in the per-executable and the system wide tables.
	seenSimple  libpf.Set[sdtypes.SimpleUnwindInfo]
	seenComplex libpf.Set[sdtypes.UnwindInfo]

	// number of stack deltas before merging, and the number of the stack
	// deltas left after merging split by the unwind info encoding
	numDeltas, numMerged, numCommand, numInline, numSimple, numComplex uint
}

func getCommand(param int32) string {
	switch param {
	case support.UnwindCommandInvalid:
		return "invalid"
	case support.UnwindCommandStop:
		return "stop"
	case support.UnwindCommandPLT:
		return "plt"
	case support.UnwindCommandSignal:
		return "signal"
	case support.UnwindCommandFramePointer:
		return "framepointer"
	default:
		return fmt.Sprintf("%#x", param)
	}
}

func getOpcode(baseReg uint8, param int32, deref bool) string {
	baseReg &^= 0xf0 // mask out RA register from high nybble
	str := ""
	switch baseReg {
	case support.UnwindRegInvalid:
		return "?"
	case support.UnwindRegCfa:
		str = "cfa"
	case support.UnwindRegPc:
		str = "pc"
	case support.UnwindRegSp:
		str = "sp"
	case support.UnwindRegFp:
		str = "fp"
	case support.UnwindRegLr:
		str = "lr"
	default:
		str = fmt.Sprintf("r%d", baseReg)
	}
	if deref {
		preDeref, postDeref := sdtypes.UnpackDerefParam(param)
		if postDeref != 0 {
			str = fmt.Sprintf("*(%s%+x)%+x", str, preDeref, postDeref)
		} else {
			str = fmt.Sprintf("*(%s%+x)", str, preDeref)
		}
	} else {
		str = fmt.Sprintf("%s%+x", str, param)
	}
	return str
}

func dumpDelta(addr uint64, info sdtypes.UnwindInfo, first, merged bool) {
	var cfa, aux string
	if info.Flags&support.UnwindFlagCommand != 0 {
		cfa = getCommand(info.Param)
	} else {
		cfa = getOpcode(info.BaseReg, info.Param, info.Flags&support.UnwindFlagDerefCfa != 0)
		aux = getOpcode(info.AuxBaseReg, info.AuxParam, false)
	}
	comment := ""
	if first {
		comment += " bb"
	}
	if raReg := info.BaseReg >> 4; raReg != 0 {
		comment += fmt.Sprintf(" ra-reg=0x%x", raReg)
	}
	if info.Flags&support.UnwindFlagLeafOnly != 0 {
		comment += " leaf-only"
	}
	if merged {
		comment += " merged"
	}
	fmt.Printf("%016x %-16s%-16s%s\n", addr, cfa, aux, comment)
}

func analyzeFile(filename string, s *stats, dump bool) error {
	absPath, err := filepath.Abs(filename)
	if err != nil {
		return fmt.Errorf("failed to get absolute path for %v: %v",
			filename, err)
	}

	elfRef := pfelf.NewReference(absPath, os.DirFS("/"))
	defer elfRef.Close()
	elfFile, err := elfRef.GetELF()
	if err != nil {
		return fmt.Errorf("failed to open ELF: %v", err)
	}
	// The unwind info encoding depends on the architecture of the ELF file,
	// which can be different from the architecture this tool runs on.
	encoder := sdtypes.NewEncoder(elfFile.Machine)

	intervals, err := elfunwindinfo.ExtractELF(elfRef)
	if err != nil {
		return fmt.Errorf("failed to extract stack deltas: %v", err)
	}

	if dump {
		fmt.Printf("%-16v %-16v%-16v %v\n", "# addr", "cfa", "fp", "flags")
	}

	file := stats{
		seenSimple:  make(libpf.Set[sdtypes.SimpleUnwindInfo]),
		seenComplex: make(libpf.Set[sdtypes.UnwindInfo]),
	}
	for _, bb := range intervals.Blocks {
		first := true
		_ = encoder.ForEachDelta(bb, func(delta *sdtypes.MergedDelta) error {
			if dump {
				dumpDelta(delta.Addr, delta.Info, first, false)
				if delta.Merged {
					dumpDelta(delta.EndAddr, delta.EndInfo, false, true)
				}
			}
			first = false
			if delta.Merged {
				file.numMerged++
				file.seenSimple[delta.Simple] = libpf.Void{}
				file.numSimple++
			} else if delta.Info.Flags&support.UnwindFlagCommand != 0 {
				file.numCommand++
			} else if simple, ok := encoder.Simple(delta.Info); !ok {
				file.seenComplex[delta.Info] = libpf.Void{}
				file.numComplex++
			} else if _, ok = encoder.Inline(simple); ok {
				file.numInline++
			} else {
				file.seenSimple[simple] = libpf.Void{}
				file.numSimple++
			}
			return nil
		})
	}
	file.numDeltas = uint(intervals.NumDeltas)
	file.print(filename)

	s.numDeltas += file.numDeltas
	s.numMerged += file.numMerged
	s.numCommand += file.numCommand
	s.numInline += file.numInline
	s.numSimple += file.numSimple
	s.numComplex += file.numComplex
	// The simple unwind infos are stored per executable.
	for info := range file.seenSimple {
		s.seenSimple[info] = libpf.Void{}
	}
	for info := range file.seenComplex {
		s.seenComplex[info] = libpf.Void{}
	}
	return nil
}

func (s *stats) print(name string) {
	numLeft := s.numDeltas - s.numMerged
	percent := func(n uint) float32 {
		if numLeft == 0 {
			return 0
		}
		return 100 * float32(n) / float32(numLeft)
	}
	fmt.Printf("# %v: %v deltas, %v after merging: "+
		"%v (%.1f%%) inline, %v (%.1f%%) simple using %v entries, "+
		"%v (%.1f%%) complex using %v entries, %v commands\n",
		name, s.numDeltas, numLeft,
		s.numInline, percent(s.numInline),
		s.numSimple, percent(s.numSimple), len(s.seenSimple),
		s.numComplex, percent(s.numComplex), len(s.seenComplex),
		s.numCommand)
}

func main() {
	s := stats{
		seenSimple:  make(libpf.Set[sdtypes.SimpleUnwindInfo]),
		seenComplex: make(libpf.Set[sdtypes.UnwindInfo]),
	}

	flag.Parse()

	if *target != "" {
		if err := analyzeFile(*target, &s, true); err != nil {
			fmt.Printf("# %s: %s\n", *target, err)
		}
	}
	for _, f := range flag.Args() {
		if err := analyzeFile(f, &s, false); err != nil {
			fmt.Printf("# %s: %s\n", f, err)
		}
	}
	// The simple entries of the total are the unique ones over all the files:
	// the sum of the per-file entries is what gets loaded.
	s.print("total")
}
