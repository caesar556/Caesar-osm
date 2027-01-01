// Package formats maps profiled binary formats to recommended reverse
// engineering capabilities and workflow stages.
package formats

import "caesar-osm/modules/reverse/profiler"

// DispatchPlan describes the recommended capability-based workflow for a
// profiled target artifact.
type DispatchPlan struct {
	Format            profiler.Format `json:"format"`
	Summary           string          `json:"summary"`
	Capabilities      []string        `json:"capabilities"`
	RecommendedStages []string        `json:"recommended_stages"`
	Notes             []string        `json:"notes,omitempty"`
}

// Plan returns the dispatch plan for a profiled binary or artifact.
func Plan(p profiler.Profile) DispatchPlan {
	var plan DispatchPlan
	plan.Format = p.Format

	switch p.Format {
	case profiler.FormatELF:
		plan.Summary = "ELF native binary"
		plan.Capabilities = []string{
			"elf-inspection",
			"static-binary-analysis",
			"disassembly",
			"runtime-tracing",
			"dynamic-debugging",
			"binary-mitigations",
		}
		plan.RecommendedStages = []string{
			"profile",
			"static_inspection",
			"decompile_or_disassemble",
			"dynamic_trace",
			"debug_and_solve",
			"independent_verification",
		}
	case profiler.FormatDotNet:
		plan.Summary = ".NET CLR assembly"
		plan.Capabilities = []string{
			"dotnet-analysis",
			"dotnet-decompilation",
			"dotnet-disassembly",
			"dotnet-deobfuscation",
		}
		plan.RecommendedStages = []string{
			"profile",
			"deobfuscate_if_needed",
			"decompile_il",
			"static_review",
			"solve",
			"independent_verification",
		}
	case profiler.FormatPE:
		plan.Summary = "PE native Windows executable"
		plan.Capabilities = []string{
			"pe-inspection",
			"static-binary-analysis",
			"disassembly",
			"decompilation",
		}
		plan.RecommendedStages = []string{
			"profile",
			"unpack_if_packed",
			"static_inspection",
			"decompile_or_disassemble",
			"solve",
			"independent_verification",
		}
		plan.Notes = append(plan.Notes, "Windows dynamic debugging (x64dbg/WinDbg/wine) is optional when available on host.")
	case profiler.FormatJavaClass, profiler.FormatJAR, profiler.FormatAPK:
		plan.Summary = "Java / Android bytecode package"
		plan.Capabilities = []string{
			"java-analysis",
			"java-decompilation",
		}
		if p.Format == profiler.FormatAPK {
			plan.Capabilities = append(plan.Capabilities, "android-analysis")
		}
		plan.RecommendedStages = []string{
			"profile",
			"unpack_manifest",
			"decompile_bytecode",
			"static_review",
			"solve",
			"independent_verification",
		}
	case profiler.FormatMachO:
		plan.Summary = "Mach-O binary"
		plan.Capabilities = []string{
			"binary-inspection",
			"static-binary-analysis",
			"disassembly",
			"decompilation",
		}
		plan.RecommendedStages = []string{
			"profile",
			"static_inspection",
			"disassemble",
			"solve",
			"independent_verification",
		}
	case profiler.FormatScript:
		plan.Summary = "Interpreted script"
		plan.Capabilities = []string{"file-profiling"}
		plan.RecommendedStages = []string{
			"profile",
			"static_review",
			"solve",
			"independent_verification",
		}
	case profiler.FormatArchive:
		plan.Summary = "Archive container"
		plan.Capabilities = []string{"archive-extraction", "file-profiling"}
		plan.RecommendedStages = []string{
			"profile",
			"extract_and_reprofile",
		}
	default:
		plan.Summary = "Unknown binary/data format"
		plan.Capabilities = []string{"file-profiling", "binary-inspection", "hex-inspection"}
		plan.RecommendedStages = []string{
			"profile",
			"hex_and_strings",
			"reclassify",
		}
	}

	if len(p.PackerHints) > 0 {
		plan.Capabilities = append([]string{"unpacking"}, plan.Capabilities...)
		plan.Notes = append(plan.Notes, "Packer hint(s) detected; attempt unpacking before deep static analysis.")
	}
	if p.Entropy >= 7.2 {
		plan.Notes = append(plan.Notes, "High overall entropy suggests packing, compression, or encryption.")
	}
	return plan
}
