// Reports executable-memory ranges that are not covered by any function body.

import java.util.HashSet;
import java.util.Set;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;

public class ReportAsm246xCodeGaps extends GhidraScript {

	private static final int DETAIL_LIMIT = 200;

	@Override
	protected void run() throws Exception {
		AddressSet gaps = findUncoveredExecutableRanges();
		int totalGaps = 0;
		int detailedGaps = 0;
		long totalBytes = 0;
		long flowReferencedGaps = 0;
		long orphanInstructionGaps = 0;

		for (AddressRange range : gaps) {
			GapStats stats = analyzeGap(range);
			totalGaps++;
			totalBytes += stats.size;
			if (stats.flowRefs > 0) {
				flowReferencedGaps++;
			}
			if (stats.instructions > 0) {
				orphanInstructionGaps++;
			}
			if (shouldPrint(stats) && detailedGaps < DETAIL_LIMIT) {
				printGap(stats);
				detailedGaps++;
			}
		}

		printf("SUMMARY gaps=%d bytes=%d flow_ref_gaps=%d orphan_instruction_gaps=%d printed=%d\n",
			totalGaps, totalBytes, flowReferencedGaps, orphanInstructionGaps, detailedGaps);
	}

	private AddressSet findUncoveredExecutableRanges() {
		AddressSet gaps = new AddressSet();

		for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
			if (!block.isExecute() || !block.getName().startsWith("CODE")) {
				continue;
			}

			Address gapStart = null;
			for (Address address = block.getStart(); address.compareTo(block.getEnd()) <= 0;
					address = address.next()) {
				Function function = currentProgram.getListing().getFunctionContaining(address);
				if (function == null) {
					if (gapStart == null) {
						gapStart = address;
					}
				} else if (gapStart != null) {
					gaps.add(gapStart, address.previous());
					gapStart = null;
				}
			}
			if (gapStart != null) {
				gaps.add(gapStart, block.getEnd());
			}
		}

		return gaps;
	}

	private GapStats analyzeGap(AddressRange range) throws Exception {
		GapStats stats = new GapStats();
		stats.start = range.getMinAddress();
		stats.end = range.getMaxAddress();
		stats.size = range.getLength();

		Set<Integer> uniqueBytes = new HashSet<>();
		Address cursor = stats.start;
		while (cursor.compareTo(stats.end) <= 0) {
			int value = currentProgram.getMemory().getByte(cursor) & 0xff;
			uniqueBytes.add(value);
			if (value == 0x00) {
				stats.zeroBytes++;
			}
			if (value == 0xff) {
				stats.ffBytes++;
			}
			if (value >= 0x20 && value <= 0x7e) {
				stats.asciiBytes++;
			}
			if (looksLikeBankedStub(cursor)) {
				stats.bankedStubPatterns++;
			}

			for (Reference reference : currentProgram.getReferenceManager().getReferencesTo(cursor)) {
				if (range.contains(reference.getFromAddress())) {
					continue;
				}
				stats.inRefs++;
				if (reference.getReferenceType().isFlow()) {
					stats.flowRefs++;
					if (stats.firstFlowRef == null) {
						stats.firstFlowRef = reference;
					}
				}
			}

			CodeUnit codeUnit = currentProgram.getListing().getCodeUnitAt(cursor);
			if (codeUnit instanceof Instruction) {
				stats.instructions++;
				cursor = cursor.add(codeUnit.getLength());
				continue;
			}
			if (codeUnit instanceof Data data && data.isDefined()) {
				stats.definedData++;
				cursor = cursor.add(codeUnit.getLength());
				continue;
			}
			stats.undefinedBytes++;
			cursor = cursor.next();
		}
		stats.uniqueBytes = uniqueBytes.size();

		Function before = null;
		Function after = null;
		for (Function function : currentProgram.getFunctionManager().getFunctions(true)) {
			Address entry = function.getEntryPoint();
			if (!entry.getAddressSpace().equals(stats.start.getAddressSpace())) {
				continue;
			}
			if (entry.compareTo(stats.start) < 0) {
				before = function;
				continue;
			}
			if (entry.compareTo(stats.end) > 0) {
				after = function;
				break;
			}
		}
		stats.beforeFunction = before == null ? "<none>" : before.getName() + "@" + before.getEntryPoint();
		stats.afterFunction = after == null ? "<none>" : after.getName() + "@" + after.getEntryPoint();
		return stats;
	}

	private boolean looksLikeBankedStub(Address address) throws Exception {
		MemoryBlock block = currentProgram.getMemory().getBlock(address);
		if (block == null || address.add(4).compareTo(block.getEnd()) > 0) {
			return false;
		}
		int b0 = currentProgram.getMemory().getByte(address) & 0xff;
		int b1 = currentProgram.getMemory().getByte(address.add(1)) & 0xff;
		int b2 = currentProgram.getMemory().getByte(address.add(2)) & 0xff;
		int b3 = currentProgram.getMemory().getByte(address.add(3)) & 0xff;
		int b4 = currentProgram.getMemory().getByte(address.add(4)) & 0xff;
		int target = (b1 << 8) | b2;
		return b0 == 0x90 && b3 == 0x61 && (b4 == 0x00 || b4 == 0x11) &&
			target >= 0x8000 && target <= 0xff6a;
	}

	private boolean shouldPrint(GapStats stats) {
		return stats.size >= 64 || stats.flowRefs > 0 || stats.instructions > 0 ||
			stats.bankedStubPatterns > 0;
	}

	private void printGap(GapStats stats) {
		double zeroPct = 100.0 * stats.zeroBytes / stats.size;
		double ffPct = 100.0 * stats.ffBytes / stats.size;
		double asciiPct = 100.0 * stats.asciiBytes / stats.size;
		printf("GAP %s-%s size=%d undef=%d instr=%d data=%d refs=%d flow_refs=%d stubs=%d " +
				"00=%.1f%% ff=%.1f%% ascii=%.1f%% unique=%d before=%s after=%s",
			stats.start, stats.end, stats.size, stats.undefinedBytes, stats.instructions,
			stats.definedData, stats.inRefs, stats.flowRefs, stats.bankedStubPatterns,
			zeroPct, ffPct, asciiPct, stats.uniqueBytes, stats.beforeFunction, stats.afterFunction);
		if (stats.firstFlowRef != null) {
			printf(" first_flow=%s:%s", stats.firstFlowRef.getFromAddress(),
				stats.firstFlowRef.getReferenceType());
		}
		println("");
	}

	private static class GapStats {
		Address start;
		Address end;
		long size;
		long undefinedBytes;
		long instructions;
		long definedData;
		long inRefs;
		long flowRefs;
		long zeroBytes;
		long ffBytes;
		long asciiBytes;
		long uniqueBytes;
		long bankedStubPatterns;
		Reference firstFlowRef;
		String beforeFunction;
		String afterFunction;
	}
}
