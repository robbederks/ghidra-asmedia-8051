// SPDX-License-Identifier: Apache-2.0

/*
 * Copyright 2025 Forest Crossman <cyrozap@gmail.com>
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package asmedia8051;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.cmd.function.CreateThunkFunctionCmd;
import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.database.function.OverlappingFunctionException;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressOutOfBoundsException;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.lang.Processor;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.SymbolTable;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

/**
 * Analyzer for processing and analyzing firmware binaries targeting ASMedia 8051 cores.
 * This analyzer is designed to work with both standard 8051 and ASMedia-specific 8051
 * processor architectures. It performs architecture-specific analysis during import.
 */
public class ASMedia8051Analyzer extends AbstractAnalyzer {

	private final static String NAME = "ASMedia 8051 Analyzer";
	private final static String DESCRIPTION = "Analyzes binaries for ASMedia 8051 cores";

	private final static String PROCESSOR_NAME_8051 = "8051";
	private final static String PROCESSOR_NAME_ASMEDIA = "ASMedia 8051";

	private final static long ASM246X_BANK_LOAD_ADDRESS = 0x8000;
	private final static long ASM246X_BANK_END_ADDRESS = 0xff6a;
	private final static int ASM246X_BANK0_TRAMPOLINE = 0x0300;
	private final static int ASM246X_BANK0_TRAMPOLINE_END = 0x0310;
	private final static int ASM246X_BANK1_TRAMPOLINE = 0x0311;
	private final static int ASM246X_BANK1_TRAMPOLINE_END = 0x0321;
	private final static int ASM246X_R3_SELECTED_READ_DISPATCH = 0x0bc8;
	private final static int ASM246X_R3_SELECTED_WRITE_DISPATCH = 0x0be6;
	private final static int ASM246X_R3_SELECTED_XDATA_READ_PRIMITIVE = 0x0ac1;
	private final static int ASM246X_R3_SELECTED_XDATA_WRITE_PRIMITIVE = 0x0adc;
	private final static int ASM246X_R3_SELECTED_ARGS_LOOKBACK = 48;
	private final static long ASM246X_DIRECT_MOVX_SCAN_LIMIT = 32;
	private final static int GENERIC_8051_FLOW_MAX_INSTRUCTIONS = 200000;
	private final static int GENERIC_8051_CALL_RETURN_INLINE_DATA_LIMIT = 96;

	// Keil C51 ?C?CCASE-style sorted-key switch/case dispatcher. The helper pops its return
	// address (= pointer to an inline {hi, lo, case} table) and JMP @A+DPTR to the matched
	// handler. Prologue: POP DPH; POP DPL; MOV R0,A; CLR A; MOVC A,@A+DPTR; JNZ rel.
	private final static byte[] C51_SWITCH_SIGNATURE =
		{ (byte)0xd0, (byte)0x83, (byte)0xd0, (byte)0x82, (byte)0xf8, (byte)0xe4, (byte)0x93, (byte)0x70 };
	private final static byte[] C51_SWITCH_SIGNATURE_ALT =
		{ (byte)0xd0, (byte)0x82, (byte)0xd0, (byte)0x83, (byte)0xf8, (byte)0xe4, (byte)0x93, (byte)0x70 };
	// How far ahead of an LCALL target the dispatcher prologue may sit (skips a small shared
	// preamble such as the 0xdef "INC DPTR; MOV A,R1; MOVX @DPTR,A; RET" fragment).
	private final static int C51_SWITCH_TARGET_SCAN_WINDOW = 8;
	private final static int C51_SWITCH_MAX_RECORDS = 128;

	private record HelperArgs(Integer r3, Integer r2, Integer r1) {}

	private final boolean materializeFunctions;

	/**
	 * Constructs an ASMedia8051Analyzer instance.
	 * Initializes the analyzer with the specified name, description, and analyzer type.
	 * Configures it to support one-time analysis and prototype mode.
	 */
	public ASMedia8051Analyzer() {
		this(false);
	}

	/**
	 * Constructs an ASMedia8051Analyzer instance.
	 * @param materializeFunctions when true, create Ghidra Function objects for
	 * generic recovered control-flow targets. The default false mode still creates
	 * evidence-backed ASMedia bank dispatch functions/thunks, but keeps generic
	 * flow recovery to references, comments, disassembly seeds, and known
	 * call-terminator overrides.
	 */
	public ASMedia8051Analyzer(boolean materializeFunctions) {
		super(NAME, DESCRIPTION, AnalyzerType.BYTE_ANALYZER);
		this.materializeFunctions = materializeFunctions;
		setPriority(new AnalysisPriority("ASMedia late firmware fixups",
			AnalysisPriority.LOW_PRIORITY.priority() + 1000));
		setSupportsOneTimeAnalysis();
		setPrototype();
	}

	@Override
	public boolean getDefaultEnablement(Program program) {
		Processor processor = program.getLanguage().getProcessor();

		// The default analyzer materializes only evidence-backed ASMedia structures.
		return processor.equals(Processor.findOrPossiblyCreateProcessor(PROCESSOR_NAME_ASMEDIA));
	}

	@Override
	public boolean canAnalyze(Program program) {
		Processor processor = program.getLanguage().getProcessor();

		// Only support analysis on standard 8051 cores and ASMedia's 8051 cores.
		return processor.equals(Processor.findOrPossiblyCreateProcessor(PROCESSOR_NAME_8051)) ||
			processor.equals(Processor.findOrPossiblyCreateProcessor(PROCESSOR_NAME_ASMEDIA));
	}

	@Override
	public boolean added(Program program, AddressSetView set, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		analyzeAsm246xBankedTrampolines(program, monitor, log);
		analyzeGeneric8051DirectFlow(program, monitor, log);
		analyzeC51SwitchTables(program, monitor, log);
		return true;
	}

	private void analyzeGeneric8051DirectFlow(Program program, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		try {
			int count = recoverGeneric8051DirectFlow(program, monitor);
			log.appendMsg("ASMedia 8051 analyzer: recovered " + count +
				" generic direct-flow targets/fallthroughs.");
		} catch (AddressOutOfBoundsException | InvalidInputException | MemoryAccessException e) {
			log.appendMsg("ASMedia 8051 generic flow recovery failed: " + e.getMessage());
		}
	}

	private int recoverGeneric8051DirectFlow(Program program, TaskMonitor monitor)
			throws CancelledException, AddressOutOfBoundsException, MemoryAccessException,
			InvalidInputException {
		Set<Address> attemptedSeeds = new HashSet<>();
		Map<Address, Boolean> returnEvidenceCache = new HashMap<>();
		int totalCount = 0;
		int scannedInstructions = 0;

		for (int pass = 0; pass < 8; pass++) {
			int passCount = 0;
			for (MemoryBlock block : program.getMemory().getBlocks()) {
				if (!isExecutableCodeBlock(block)) {
					continue;
				}

				AddressSet blockSet = new AddressSet(block.getStart(), block.getEnd());
				InstructionIterator instructions =
					program.getListing().getInstructions(blockSet, true);
				while (instructions.hasNext()) {
					monitor.checkCancelled();
					if (++scannedInstructions > GENERIC_8051_FLOW_MAX_INSTRUCTIONS) {
						return totalCount;
					}

					Instruction instruction = instructions.next();
					passCount += recoverGeneric8051InstructionFlow(program, block, instruction,
						attemptedSeeds, returnEvidenceCache, monitor);
				}
			}

			totalCount += passCount;
			if (passCount == 0) {
				break;
			}
		}

		return totalCount;
	}

	private int recoverGeneric8051InstructionFlow(Program program, MemoryBlock block,
			Instruction instruction, Set<Address> attemptedSeeds,
			Map<Address, Boolean> returnEvidenceCache, TaskMonitor monitor)
			throws AddressOutOfBoundsException, MemoryAccessException, InvalidInputException,
			CancelledException {
		Address instructionAddress = instruction.getAddress();
		if (program.getListing().getFunctionContaining(instructionAddress) == null) {
			return 0;
		}

		long instructionOffset = instructionAddress.getOffset() - block.getStart().getOffset();
		if (instructionOffset < 0 || instructionOffset >= block.getSize()) {
			return 0;
		}

		int opcode = getUnsignedByte(block, instructionOffset);
		int count = 0;

		if (is8051DirectCallOpcode(opcode)) {
			Address target = get8051AbsoluteTarget(program, block, instructionAddress, opcode);
			if (target != null) {
				boolean targetConsumesReturnAddress =
					targetConsumes8051ReturnAddress(program, target);
				if (materializeFunctions) {
					count += ensureFunctionAt(program, target, attemptedSeeds, monitor);
				} else {
					count += ensureInstructionAt(program, target, attemptedSeeds, monitor);
				}

				if (targetConsumesReturnAddress) {
					if (instruction.getFlowOverride() != FlowOverride.CALL_RETURN) {
						instruction.setFlowOverride(FlowOverride.CALL_RETURN);
						count++;
					}
					count += clearDecodedFallthroughAfterCallReturn(program, instruction, monitor);
					return count;
				}

				boolean targetReturns = targetHasReturnEvidence(program, target, returnEvidenceCache);
				if (targetReturns && instruction.getFlowOverride() == FlowOverride.CALL_RETURN) {
					instruction.setFlowOverride(FlowOverride.NONE);
					count++;
				}

				if (materializeFunctions) {
					if (targetReturns) {
						count += ensureInstructionAt(program, instruction.getDefaultFallThrough(),
							attemptedSeeds, monitor);
					}
				} else {
					count += ensureInstructionAt(program, instruction.getDefaultFallThrough(),
						attemptedSeeds, monitor);
				}
			}
			return count;
		}

		Address target = get8051DirectNonCallTarget(program, block, instructionAddress, opcode);
		if (target != null) {
			count += ensureInstructionAt(program, target, attemptedSeeds, monitor);
		}

		if (is8051ConditionalBranchOpcode(opcode)) {
			count += ensureInstructionAt(program, instruction.getDefaultFallThrough(), attemptedSeeds,
				monitor);
		}

		return count;
	}

	private boolean isExecutableCodeBlock(MemoryBlock block) {
		return block.isExecute() && !block.getStart().getAddressSpace().isRegisterSpace();
	}

	private boolean is8051DirectCallOpcode(int opcode) {
		opcode &= 0xff;
		return opcode == 0x12 || (opcode & 0x1f) == 0x11;
	}

	private boolean is8051AbsoluteJumpOpcode(int opcode) {
		opcode &= 0xff;
		return opcode == 0x02 || (opcode & 0x1f) == 0x01;
	}

	private boolean is8051RelativeJumpOpcode(int opcode) {
		return (opcode & 0xff) == 0x80 || is8051ConditionalBranchOpcode(opcode);
	}

	private boolean is8051ConditionalBranchOpcode(int opcode) {
		opcode &= 0xff;
		return opcode == 0x10 || opcode == 0x20 || opcode == 0x30 ||
			opcode == 0x40 || opcode == 0x50 || opcode == 0x60 || opcode == 0x70 ||
			opcode == 0xd5 || (opcode >= 0xb4 && opcode <= 0xbf) ||
			(opcode >= 0xd8 && opcode <= 0xdf);
	}

	private Address get8051DirectNonCallTarget(Program program, MemoryBlock block,
			Address instructionAddress, int opcode)
			throws AddressOutOfBoundsException, MemoryAccessException {
		opcode &= 0xff;
		if (is8051AbsoluteJumpOpcode(opcode)) {
			return get8051AbsoluteTarget(program, block, instructionAddress, opcode);
		}
		if (is8051RelativeJumpOpcode(opcode)) {
			return get8051RelativeTarget(program, block, instructionAddress, opcode);
		}
		return null;
	}

	private Address get8051AbsoluteTarget(Program program, MemoryBlock block,
			Address instructionAddress, int opcode)
			throws AddressOutOfBoundsException, MemoryAccessException {
		long offset = instructionAddress.getOffset() - block.getStart().getOffset();
		opcode &= 0xff;

		int targetOffset;
		if (opcode == 0x02 || opcode == 0x12) {
			if (offset + 2 >= block.getSize()) {
				return null;
			}
			targetOffset = (getUnsignedByte(block, offset + 1) << 8) |
				getUnsignedByte(block, offset + 2);
		} else {
			if (offset + 1 >= block.getSize()) {
				return null;
			}
			long nextOffset = (instructionAddress.getOffset() + 2) & 0xffff;
			targetOffset = (int)((nextOffset & 0xf800) |
				((opcode & 0xe0) << 3) | getUnsignedByte(block, offset + 1));
		}

		return resolveCodeTarget(program, block, targetOffset);
	}

	private Address get8051RelativeTarget(Program program, MemoryBlock block,
			Address instructionAddress, int opcode)
			throws AddressOutOfBoundsException, MemoryAccessException {
		int length = ASMedia8051InstructionInfo.length(opcode);
		int relOffset = switch (opcode & 0xff) {
			case 0x10, 0x20, 0x30, 0xb4, 0xb5, 0xb6, 0xb7, 0xd5 -> 2;
			default -> 1;
		};
		if ((opcode & 0xff) >= 0xb8 && (opcode & 0xff) <= 0xbf) {
			relOffset = 2;
		}

		long offset = instructionAddress.getOffset() - block.getStart().getOffset();
		if (offset + relOffset >= block.getSize()) {
			return null;
		}

		int relative = (byte)getUnsignedByte(block, offset + relOffset);
		int targetOffset = (int)((instructionAddress.getOffset() + length + relative) & 0xffff);
		return resolveCodeTarget(program, block, targetOffset);
	}

	private Address resolveCodeTarget(Program program, MemoryBlock sourceBlock, int targetOffset) {
		Address sameBlockTarget = addressInBlock(sourceBlock, targetOffset);
		if (sameBlockTarget != null) {
			return sameBlockTarget;
		}

		for (MemoryBlock block : program.getMemory().getBlocks()) {
			if (!isExecutableCodeBlock(block) || block.isOverlay()) {
				continue;
			}
			Address target = addressInBlock(block, targetOffset);
			if (target != null) {
				return target;
			}
		}

		for (MemoryBlock block : program.getMemory().getBlocks()) {
			if (!isExecutableCodeBlock(block)) {
				continue;
			}
			Address target = addressInBlock(block, targetOffset);
			if (target != null) {
				return target;
			}
		}

		return null;
	}

	private Address addressInBlock(MemoryBlock block, long offset) {
		if (offset < block.getStart().getOffset() || offset > block.getEnd().getOffset()) {
			return null;
		}
		return block.getStart().getAddressSpace().getAddress(offset);
	}

	private int ensureInstructionAt(Program program, Address address, Set<Address> attemptedSeeds,
			TaskMonitor monitor) throws InvalidInputException, CancelledException {
		if (address == null || !program.getMemory().contains(address) ||
				program.getListing().getInstructionAt(address) != null) {
			return 0;
		}

		MemoryBlock block = program.getMemory().getBlock(address);
		if (block != null) {
			try {
				clearAutoCodeOverlappingSeed(program, block, address, monitor);
			} catch (MemoryAccessException | AddressOutOfBoundsException e) {
				return 0;
			}
		}

		DisassembleCommand disassemble = new DisassembleCommand(address, null, true);
		disassemble.enableCodeAnalysis(false);
		disassemble.applyTo(program, monitor);
		Instruction instruction = program.getListing().getInstructionAt(address);
		if (instruction == null) {
			return 0;
		}
		CreateFunctionCmd.fixupFunctionBody(program, instruction, monitor);
		attemptedSeeds.add(address);
		return 1;
	}

	private int clearDecodedFallthroughAfterCallReturn(Program program, Instruction instruction,
			TaskMonitor monitor) throws InvalidInputException, CancelledException {
		Address start = instruction.getAddress().add(instruction.getLength());
		if (start == null || !program.getMemory().contains(start)) {
			return 0;
		}

		Function owner = program.getListing().getFunctionContaining(instruction.getAddress());
		if (owner == null) {
			return 0;
		}

		Address end = null;
		Address cursor = start;
		for (int byteCount = 0; byteCount < GENERIC_8051_CALL_RETURN_INLINE_DATA_LIMIT &&
				cursor != null && program.getMemory().contains(cursor);) {
			monitor.checkCancelled();
			if (hasIncomingFlowReferenceFromOutside(program, cursor, start, cursor)) {
				break;
			}

			Instruction decoded = program.getListing().getInstructionAt(cursor);
			if (decoded == null) {
				break;
			}
			Function containing = program.getListing().getFunctionContaining(cursor);
			if (containing != null && !containing.equals(owner)) {
				break;
			}

			end = decoded.getMaxAddress();
			int length = decoded.getLength();
			byteCount += length;
			cursor = end.next();
		}

		if (end == null) {
			return 0;
		}

		program.getListing().clearCodeUnits(start, end, false, monitor);
		setCommentIfMissing(program.getListing(), instruction.getAddress(),
			"8051 call-return helper consumes the return address; decoded fallthrough bytes are inline data");
		return 1;
	}

	private boolean hasIncomingFlowReferenceFromOutside(Program program, Address address,
			Address protectedStart, Address protectedEnd) {
		for (ghidra.program.model.symbol.Reference reference :
				program.getReferenceManager().getReferencesTo(address)) {
			if (!reference.getReferenceType().isFlow()) {
				continue;
			}
			Address from = reference.getFromAddress();
			if (from.compareTo(protectedStart) >= 0 && from.compareTo(protectedEnd) <= 0) {
				continue;
			}
			return true;
		}
		return false;
	}

	private void clearAutoCodeOverlappingSeed(Program program, MemoryBlock block, Address address,
			TaskMonitor monitor)
			throws MemoryAccessException, AddressOutOfBoundsException, CancelledException {
		long offset = address.getOffset() - block.getStart().getOffset();
		if (offset < 0 || offset >= block.getSize()) {
			return;
		}

		int opcode = getUnsignedByte(block, offset);
		int length = ASMedia8051InstructionInfo.length(opcode);
		if (length <= 1 || offset + length > block.getSize()) {
			return;
		}

		Address end = address.add(length - 1);
		Address cursor = address;
		while (cursor.compareTo(end) <= 0) {
			CodeUnit codeUnit = program.getListing().getCodeUnitContaining(cursor);
			if (!(codeUnit instanceof Instruction instruction)) {
				cursor = cursor.next();
				continue;
			}
			if (instruction.getAddress().equals(address)) {
				return;
			}
			if (!canClearAutoInstructionForSeed(program, instruction, address, end)) {
				return;
			}
			clearAutoInstructionForSeed(program, instruction, monitor);
			cursor = address;
		}
	}

	private boolean canClearAutoInstructionForSeed(Program program, Instruction instruction,
			Address seedStart, Address seedEnd) {
		if (hasIncomingFlowReferenceFromOutside(program, instruction.getAddress(), seedStart, seedEnd)) {
			return false;
		}

		Function function = program.getListing().getFunctionContaining(instruction.getAddress());
		if (function == null) {
			return true;
		}
		if (!function.getEntryPoint().equals(instruction.getAddress())) {
			return false;
		}
		if (!isGeneratedFunctionName(function.getName())) {
			return false;
		}

		for (Address bodyAddress : function.getBody().getAddresses(true)) {
			if (hasIncomingFlowReferenceFromOutside(program, bodyAddress, seedStart, seedEnd)) {
				return false;
			}
		}
		return true;
	}

	private void clearAutoInstructionForSeed(Program program, Instruction instruction,
			TaskMonitor monitor) throws CancelledException {
		Function function = program.getListing().getFunctionContaining(instruction.getAddress());
		if (function != null) {
			AddressSet body = new AddressSet(function.getBody());
			program.getFunctionManager().removeFunction(function.getEntryPoint());
			program.getListing().clearCodeUnits(body.getMinAddress(), body.getMaxAddress(), false,
				monitor);
			return;
		}

		program.getListing().clearCodeUnits(instruction.getMinAddress(), instruction.getMaxAddress(),
			false, monitor);
	}

	private boolean isGeneratedFunctionName(String name) {
		return name.startsWith("FUN_") || name.startsWith("SUB_");
	}

	private int ensureFunctionAt(Program program, Address address, Set<Address> attemptedSeeds,
			TaskMonitor monitor) throws InvalidInputException, CancelledException {
		int count = ensureInstructionAt(program, address, attemptedSeeds, monitor);
		if (program.getListing().getFunctionAt(address) != null) {
			return count;
		}
		Function containingFunction = program.getListing().getFunctionContaining(address);
		if (containingFunction != null) {
			return count;
		}

		CreateFunctionCmd create = new CreateFunctionCmd(address);
		if (create.applyTo(program, monitor) &&
				program.getListing().getFunctionAt(address) != null) {
			count++;
		}
		return count;
	}

	private boolean targetConsumes8051ReturnAddress(Program program, Address target)
			throws MemoryAccessException {
		if (!program.getMemory().contains(target)) {
			return false;
		}

		byte[] bytes = new byte[4];
		try {
			program.getMemory().getBytes(target, bytes);
		} catch (AddressOutOfBoundsException e) {
			return false;
		}
		if ((bytes[0] & 0xff) != 0xd0 || (bytes[2] & 0xff) != 0xd0) {
			return false;
		}

		int firstPop = bytes[1] & 0xff;
		int secondPop = bytes[3] & 0xff;
		return (firstPop == 0x82 && secondPop == 0x83) ||
			(firstPop == 0x83 && secondPop == 0x82);
	}

	private boolean targetHasReturnEvidence(Program program, Address target,
			Map<Address, Boolean> returnEvidenceCache)
			throws AddressOutOfBoundsException, MemoryAccessException {
		Function function = program.getListing().getFunctionContaining(target);
		if (function == null) {
			return false;
		}
		Address entryPoint = function.getEntryPoint();
		Boolean cached = returnEvidenceCache.get(entryPoint);
		if (cached != null) {
			return cached;
		}

		boolean hasReturnEvidence = false;
		if (!function.hasNoReturn()) {
			hasReturnEvidence = true;
		}
		else if (functionIsSmallTailJumpThunkToReturningFunction(program, function)) {
			function.setNoReturn(false);
			hasReturnEvidence = true;
		}

		returnEvidenceCache.put(entryPoint, hasReturnEvidence);
		return hasReturnEvidence;
	}

	private boolean functionBodyContains8051Return(Program program, Function function)
			throws AddressOutOfBoundsException, MemoryAccessException {
		InstructionIterator instructions =
			program.getListing().getInstructions(function.getBody(), true);
		while (instructions.hasNext()) {
			Instruction instruction = instructions.next();
			MemoryBlock block = program.getMemory().getBlock(instruction.getAddress());
			if (block == null) {
				continue;
			}
			long offset = instruction.getAddress().getOffset() - block.getStart().getOffset();
			int opcode = getUnsignedByte(block, offset);
			if (opcode == 0x22 || opcode == 0x32) {
				return true;
			}
		}
		return false;
	}

	private boolean functionIsSmallTailJumpThunkToReturningFunction(Program program, Function function)
			throws AddressOutOfBoundsException, MemoryAccessException {
		InstructionIterator instructions =
			program.getListing().getInstructions(function.getBody(), true);
		Instruction lastInstruction = null;
		int instructionCount = 0;
		while (instructions.hasNext()) {
			lastInstruction = instructions.next();
			if (++instructionCount > 8) {
				return false;
			}
		}
		if (lastInstruction == null) {
			return false;
		}

		Address target = get8051UnconditionalDirectJumpTarget(program, lastInstruction);
		if (target == null) {
			return false;
		}

		Function targetFunction = program.getListing().getFunctionContaining(target);
		if (targetFunction == null || targetFunction.equals(function)) {
			return false;
		}
		if (!targetFunction.hasNoReturn()) {
			return true;
		}
		return false;
	}

	private Address get8051UnconditionalDirectJumpTarget(Program program, Instruction instruction)
			throws AddressOutOfBoundsException, MemoryAccessException {
		MemoryBlock block = program.getMemory().getBlock(instruction.getAddress());
		if (block == null) {
			return null;
		}

		long offset = instruction.getAddress().getOffset() - block.getStart().getOffset();
		if (offset < 0 || offset >= block.getSize()) {
			return null;
		}

		int opcode = getUnsignedByte(block, offset);
		if (is8051AbsoluteJumpOpcode(opcode) || opcode == 0x80) {
			return get8051DirectNonCallTarget(program, block, instruction.getAddress(), opcode);
		}
		return null;
	}

	private void analyzeAsm246xBankedTrampolines(Program program, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		Memory memory = program.getMemory();
		MemoryBlock common = memory.getBlock("CODE_COMMON");
		MemoryBlock bank0 = memory.getBlock("CODE_BANK0");
		MemoryBlock bank1 = memory.getBlock("CODE_BANK1");

		if (common == null || bank0 == null || bank1 == null) {
			return;
		}

		try {
			addLabel(program, common.getStart().add(ASM246X_BANK0_TRAMPOLINE),
				"bank0_dptr_trampoline");
			addLabel(program, common.getStart().add(ASM246X_BANK1_TRAMPOLINE),
				"bank1_dptr_trampoline");
			setCommentIfMissing(program.getListing(), common.getStart().add(ASM246X_BANK0_TRAMPOLINE),
				"ASM246x bank-0 DPTR trampoline: pushes DPTR as return target, sets SFR96=0, ret");
			setCommentIfMissing(program.getListing(), common.getStart().add(ASM246X_BANK1_TRAMPOLINE),
				"ASM246x bank-1 DPTR trampoline: pushes DPTR as return target, sets SFR96=1, ret");
			createBoundedFunction(program, common.getStart().add(ASM246X_BANK0_TRAMPOLINE),
				common.getStart().add(ASM246X_BANK0_TRAMPOLINE_END), "bank0_dptr_trampoline",
				monitor);
			createBoundedFunction(program, common.getStart().add(ASM246X_BANK1_TRAMPOLINE),
				common.getStart().add(ASM246X_BANK1_TRAMPOLINE_END), "bank1_dptr_trampoline",
				monitor);
			addR3SelectedHelperLabels(program, common);
			if (materializeFunctions) {
				ensureR3SelectedHelpersReturn(program, common, monitor);
			}

			int count = analyzeDirectBankedStubs(program, common, bank0, bank1, monitor);
			log.appendMsg("ASMedia ASM246x analyzer: resolved " + count + " direct banked stubs.");

			int movxCount = analyzeConstantDptrMovxReferences(program, monitor);
			log.appendMsg("ASMedia ASM246x analyzer: resolved " + movxCount +
				" constant DPTR MOVX references.");

			int r3SelectedCount = analyzeR3SelectedHelperCallsites(program, monitor);
			log.appendMsg("ASMedia ASM246x analyzer: resolved " + r3SelectedCount +
				" R3-selected helper callsites.");
		} catch (AddressOutOfBoundsException | InvalidInputException | MemoryAccessException e) {
			log.appendMsg("ASMedia ASM246x analyzer failed: " + e.getMessage());
		}
	}

	private void addR3SelectedHelperLabels(Program program, MemoryBlock common)
			throws AddressOutOfBoundsException, InvalidInputException {
		Listing listing = program.getListing();
		addLabel(program, common.getStart().add(ASM246X_R3_SELECTED_XDATA_READ_PRIMITIVE),
			"r3_xdata_read_primitive");
		addLabel(program, common.getStart().add(ASM246X_R3_SELECTED_XDATA_WRITE_PRIMITIVE),
			"r3_xdata_write_primitive");
		addLabel(program, common.getStart().add(ASM246X_R3_SELECTED_READ_DISPATCH),
			"r3_read_dispatch");
		addLabel(program, common.getStart().add(ASM246X_R3_SELECTED_WRITE_DISPATCH),
			"r3_write_dispatch");
		setCommentIfMissing(listing, common.getStart().add(ASM246X_R3_SELECTED_XDATA_READ_PRIMITIVE),
			"ASM246x R3-selected XDATA read primitive: R2:R1 address, DPX=(R3-1)&0x7f, returns A, restores DPX=0");
		setCommentIfMissing(listing, common.getStart().add(ASM246X_R3_SELECTED_XDATA_WRITE_PRIMITIVE),
			"ASM246x R3-selected XDATA write primitive: A value, R2:R1 address, DPX=(R3-1)&0x7f, restores DPX=0");
		setCommentIfMissing(listing, common.getStart().add(ASM246X_R3_SELECTED_READ_DISPATCH),
			"ASM246x R3-selected read dispatch: R3 selector, R2:R1 address, returns A; R3<0x80 selects XDATA DPX=(R3-1)&0x7f, R3>=0x80 is not modeled as XDATA");
		setCommentIfMissing(listing, common.getStart().add(ASM246X_R3_SELECTED_WRITE_DISPATCH),
			"ASM246x R3-selected write dispatch: A value, R3 selector, R2:R1 address; R3<0x80 selects XDATA DPX=(R3-1)&0x7f, R3>=0x80 is not modeled as XDATA");
	}

	private void ensureR3SelectedHelpersReturn(Program program, MemoryBlock common, TaskMonitor monitor)
			throws AddressOutOfBoundsException, InvalidInputException, MemoryAccessException {
		ensureReturningFunction(program, common.getStart().add(ASM246X_R3_SELECTED_XDATA_READ_PRIMITIVE),
			"r3_xdata_read_primitive", monitor);
		ensureReturningFunction(program, common.getStart().add(ASM246X_R3_SELECTED_XDATA_WRITE_PRIMITIVE),
			"r3_xdata_write_primitive", monitor);
		ensureReturningFunction(program, common.getStart().add(ASM246X_R3_SELECTED_READ_DISPATCH),
			"r3_read_dispatch", monitor);
		ensureReturningFunction(program, common.getStart().add(ASM246X_R3_SELECTED_WRITE_DISPATCH),
			"r3_write_dispatch", monitor);
	}

	private void ensureReturningFunction(Program program, Address address, String name,
			TaskMonitor monitor) throws InvalidInputException, MemoryAccessException {
		Function function = disassembleAndCreateFunction(program, address, name, monitor);
		markFunctionReturning(function);
	}

	private void markFunctionReturning(Function function) {
		if (function != null && function.hasNoReturn()) {
			function.setNoReturn(false);
		}
	}

	private int analyzeDirectBankedStubs(Program program, MemoryBlock common, MemoryBlock bank0,
			MemoryBlock bank1, TaskMonitor monitor)
			throws CancelledException, AddressOutOfBoundsException, InvalidInputException,
			MemoryAccessException {
		ReferenceManager references = program.getReferenceManager();
		Listing listing = program.getListing();
		int count = 0;

		long scanLength = common.getSize();
		for (long offset = 0; offset + 5 <= scanLength; offset++) {
			monitor.checkCancelled();

			Address stubAddress = common.getStart().add(offset);
			byte[] bytes = new byte[5];
			common.getBytes(stubAddress, bytes);

			if ((bytes[0] & 0xff) != 0x90 || (bytes[3] & 0xff) != 0x61) {
				continue;
			}

			int trampoline = switch (bytes[4] & 0xff) {
				case 0x00 -> ASM246X_BANK0_TRAMPOLINE;
				case 0x11 -> ASM246X_BANK1_TRAMPOLINE;
				default -> -1;
			};
			if (trampoline < 0) {
				continue;
			}

			int targetOffset = ((bytes[1] & 0xff) << 8) | (bytes[2] & 0xff);
			if (targetOffset < ASM246X_BANK_LOAD_ADDRESS || targetOffset > ASM246X_BANK_END_ADDRESS) {
				continue;
			}

			MemoryBlock targetBlock = trampoline == ASM246X_BANK0_TRAMPOLINE ? bank0 : bank1;
			int bankNumber = trampoline == ASM246X_BANK0_TRAMPOLINE ? 0 : 1;
			Address targetAddress = targetBlock.getStart().add(targetOffset - ASM246X_BANK_LOAD_ADDRESS);
			Address ajmpAddress = stubAddress.add(3);
			Address trampolineAddress = common.getStart().add(trampoline);
			String targetName = String.format("bank%d_%04x", bankNumber, targetOffset);
			String stubName = String.format("bank%d_%04x_stub_%04x",
				bankNumber, targetOffset, stubAddress.getOffset());

			addLabel(program, targetAddress, targetName);
			addLabel(program, stubAddress, stubName);
			disassembleAndCreateFunction(program, targetAddress, targetName, monitor);
			createBoundedBankedStubThunk(program, stubAddress, stubName, targetAddress, monitor);
			references.addMemoryReference(stubAddress, targetAddress, RefType.COMPUTED_CALL,
				SourceType.ANALYSIS, 0);
			references.removeAllReferencesFrom(ajmpAddress);
			references.addMemoryReference(ajmpAddress, trampolineAddress, RefType.DATA,
				SourceType.ANALYSIS, ReferenceManager.MNEMONIC);

			setCommentIfMissing(listing, stubAddress, String.format(
				"ASM246x banked dispatch stub: bank %d CODE:0x%04x via trampoline 0x%04x",
				bankNumber, targetOffset, trampoline));
			count++;
		}

		return count;
	}

	private Function createBoundedFunction(Program program, Address start, Address end, String name,
			TaskMonitor monitor) throws InvalidInputException {
		if (program.getListing().getInstructionAt(start) == null) {
			DisassembleCommand disassemble = new DisassembleCommand(start, null, true);
			disassemble.enableCodeAnalysis(false);
			disassemble.applyTo(program, monitor);
		}

		AddressSet body = new AddressSet(start, end);
		removeUnboundedFunctionsOverlappingBody(program, body);
		Function function = program.getListing().getFunctionAt(start);
		if (function == null) {
			try {
				function = program.getListing().createFunction(name, start, body, SourceType.ANALYSIS);
			} catch (OverlappingFunctionException e) {
				addLabel(program, start, name);
				return null;
			}
		}
		renameFunctionOrAddLabel(program, start, name);
		return program.getListing().getFunctionAt(start);
	}

	private Function createBoundedBankedStubThunk(Program program, Address stubAddress,
			String stubName, Address targetAddress, TaskMonitor monitor)
			throws AddressOutOfBoundsException, InvalidInputException {
		if (program.getListing().getInstructionAt(stubAddress) == null) {
			DisassembleCommand disassemble = new DisassembleCommand(stubAddress, null, true);
			disassemble.enableCodeAnalysis(false);
			disassemble.applyTo(program, monitor);
		}

		addLabel(program, stubAddress, stubName);
		AddressSet stubBody = new AddressSet(stubAddress, stubAddress.add(4));
		markBankedStubTerminal(program, stubAddress);
		removeUnboundedFunctionsOverlappingBody(program, stubBody);

		Function existingThunk = program.getListing().getFunctionAt(stubAddress);
		if (existingThunk != null && existingThunk.getBody().hasSameAddresses(stubBody)) {
			if (existingThunk.isThunk()) {
				renameFunctionOrAddLabel(program, stubAddress, stubName);
				return existingThunk;
			}
			program.getFunctionManager().removeFunction(stubAddress);
		}

		CreateThunkFunctionCmd create =
			new CreateThunkFunctionCmd(stubAddress, stubBody, targetAddress);
		create.applyTo(program, monitor);

		Function thunk = create.getThunkFunction();
		if (thunk != null) {
			renameFunctionOrAddLabel(program, stubAddress, stubName);
		}
		return thunk;
	}

	private void markBankedStubTerminal(Program program, Address stubAddress)
			throws AddressOutOfBoundsException {
		Instruction jump = program.getListing().getInstructionAt(stubAddress.add(3));
		if (jump != null && jump.getFlowOverride() != FlowOverride.RETURN) {
			jump.setFlowOverride(FlowOverride.RETURN);
		}
	}

	private void removeUnboundedFunctionsOverlappingBody(Program program, AddressSet body) {
		List<Address> functionsToRemove = new ArrayList<>();
		Iterator<Function> overlappingFunctions =
			program.getFunctionManager().getFunctionsOverlapping(body);
		while (overlappingFunctions.hasNext()) {
			Function function = overlappingFunctions.next();
			if (!function.getBody().hasSameAddresses(body)) {
				functionsToRemove.add(function.getEntryPoint());
			}
		}

		for (Address entry : functionsToRemove) {
			program.getFunctionManager().removeFunction(entry);
		}
	}

	private Function disassembleAndCreateFunction(Program program, Address address, String name,
			TaskMonitor monitor) throws InvalidInputException {
		if (program.getListing().getInstructionAt(address) == null) {
			DisassembleCommand disassemble = new DisassembleCommand(address, null, true);
			disassemble.applyTo(program, monitor);
		}

		Function function = program.getListing().getFunctionAt(address);
		if (function == null && program.getListing().getFunctionContaining(address) != null) {
			addLabel(program, address, name);
			return null;
		}
		if (function == null) {
			CreateFunctionCmd create = new CreateFunctionCmd(name, address, null, SourceType.ANALYSIS,
				true, true);
			create.applyTo(program);
		}
		renameFunctionOrAddLabel(program, address, name);
		return program.getListing().getFunctionAt(address);
	}

	private void renameFunctionOrAddLabel(Program program, Address address, String name)
			throws InvalidInputException {
		Function function = program.getListing().getFunctionAt(address);
		if (function == null) {
			addLabel(program, address, name);
			return;
		}

		if (function.getName().equals(name)) {
			return;
		}

		try {
			function.setName(name, SourceType.ANALYSIS);
		} catch (DuplicateNameException e) {
			addLabel(program, address, name);
		}
	}

	private int analyzeConstantDptrMovxReferences(Program program, TaskMonitor monitor)
			throws CancelledException, AddressOutOfBoundsException, MemoryAccessException,
			InvalidInputException {
		AddressSpace extmem = program.getAddressFactory().getAddressSpace("EXTMEM");
		if (extmem == null) {
			return 0;
		}

		int count = 0;
		Set<Address> markedMovxAddresses = new HashSet<>();

		for (MemoryBlock block : program.getMemory().getBlocks()) {
			if (!block.getName().startsWith("CODE")) {
				continue;
			}

			byte[] bytes = new byte[(int)block.getSize()];
			block.getBytes(block.getStart(), bytes);
			for (int offset = 0; offset + 3 <= bytes.length; offset++) {
				monitor.checkCancelled();

				if (ASMedia8051InstructionInfo.unsignedByte(bytes, offset) != 0x90) {
					continue;
				}

				int dptr = (ASMedia8051InstructionInfo.unsignedByte(bytes, offset + 1) << 8) |
					ASMedia8051InstructionInfo.unsignedByte(bytes, offset + 2);
				count += analyzeConstantDptrMovxSequence(program, block, bytes, extmem, offset, dptr,
					markedMovxAddresses);
			}
		}

		return count;
	}

	private int analyzeConstantDptrMovxSequence(Program program, MemoryBlock block, byte[] bytes,
			AddressSpace extmem, int dptrOffset, int dptr, Set<Address> markedMovxAddresses)
			throws AddressOutOfBoundsException, InvalidInputException {
		Memory memory = program.getMemory();
		ReferenceManager references = program.getReferenceManager();
		Listing listing = program.getListing();
		int count = 0;
		int currentDptr = dptr;
		long scanOffset = dptrOffset + 3L;
		long scanLimit = Math.min(bytes.length, dptrOffset + ASM246X_DIRECT_MOVX_SCAN_LIMIT);

		while (scanOffset < scanLimit) {
			int opcode = ASMedia8051InstructionInfo.unsignedByte(bytes, (int)scanOffset);

			if (opcode == 0x90) {
				break;
			}
			if (opcode == 0xe0 || opcode == 0xf0) {
				Address movxAddress = block.getStart().add(scanOffset);
				Address targetAddress = extmem.getAddress(currentDptr);
				if (memory.contains(targetAddress) && markedMovxAddresses.add(movxAddress)) {
					boolean isRead = opcode == 0xe0;
					references.addMemoryReference(movxAddress, targetAddress,
						isRead ? RefType.READ : RefType.WRITE, SourceType.ANALYSIS, 0);
					addXdataLabel(program, targetAddress);
					setCommentIfMissing(listing, movxAddress, String.format(
						"ASM246x XDATA %s: EXTMEM:0x%05x (DPX=0, DPTR=0x%04x)",
						isRead ? "read" : "write", currentDptr, currentDptr));
					count++;
				}
				scanOffset++;
				continue;
			}
			if (opcode == 0xa3) {
				currentDptr = (currentDptr + 1) & 0xffff;
				scanOffset++;
				continue;
			}
			if (ASMedia8051InstructionInfo.isControlFlowBoundary(opcode) ||
					ASMedia8051InstructionInfo.clobbersDptrOrDpx(bytes, (int)scanOffset, bytes.length)) {
				break;
			}

			int length = ASMedia8051InstructionInfo.length(opcode);
			if (length <= 0 || scanOffset + length > bytes.length) {
				break;
			}
			scanOffset += length;
		}

		return count;
	}

	private int analyzeR3SelectedHelperCallsites(Program program, TaskMonitor monitor)
			throws CancelledException, AddressOutOfBoundsException, MemoryAccessException,
			InvalidInputException {
		AddressSpace extmem = program.getAddressFactory().getAddressSpace("EXTMEM");

		Memory memory = program.getMemory();
		ReferenceManager references = program.getReferenceManager();
		Listing listing = program.getListing();
		int count = 0;

		for (MemoryBlock block : memory.getBlocks()) {
			if (!block.getName().startsWith("CODE")) {
				continue;
			}

			for (long offset = 0; offset + 3 <= block.getSize(); offset++) {
				monitor.checkCancelled();

				int opcode = getUnsignedByte(block, offset);
				if (opcode != 0x12 && opcode != 0x02) {
					continue;
				}

				int target = (getUnsignedByte(block, offset + 1) << 8) | getUnsignedByte(block, offset + 2);
				if (target != ASM246X_R3_SELECTED_READ_DISPATCH &&
						target != ASM246X_R3_SELECTED_WRITE_DISPATCH) {
					continue;
				}

				HelperArgs args = findRecentR3SelectedArgs(block, offset);
				if (args.r3() == null || args.r2() == null || args.r1() == null) {
					continue;
				}

				boolean isRead = target == ASM246X_R3_SELECTED_READ_DISPATCH;
				int registerAddress = (args.r2() << 8) | args.r1();
				String helperKind = isRead ? "read" : "write";
				Address callAddress = block.getStart().add(offset);
				int selector = args.r3();

				if (selector < 0x80) {
					int dpx = (selector - 1) & 0x7f;
					long targetOffset = ((long)dpx << 16) | registerAddress;
					boolean targetMapped = false;
					if (extmem != null) {
						Address targetAddress = extmem.getAddress(targetOffset);
						targetMapped = memory.contains(targetAddress);
						if (targetMapped) {
							references.addMemoryReference(callAddress, targetAddress,
								isRead ? RefType.READ : RefType.WRITE, SourceType.ANALYSIS,
								ReferenceManager.MNEMONIC);
							addXdataLabel(program, targetAddress);
						}
					}
					setCommentIfMissing(listing, callAddress, String.format(
						"ASM246x R3-selected %s: R3=0x%02x, DPX=0x%02x, addr=0x%04x, EXTMEM:0x%05x%s",
						helperKind, selector, dpx, registerAddress, targetOffset,
						targetMapped ? "" : " (unmapped)"));
				} else {
					setCommentIfMissing(listing, callAddress, String.format(
						"ASM246x R3-selected %s: R3=0x%02x, R2:R1=0x%04x; selector is not modeled as XDATA",
						helperKind, selector, registerAddress));
				}
				count++;
			}
		}

		return count;
	}

	private HelperArgs findRecentR3SelectedArgs(MemoryBlock block, long callOffset)
			throws AddressOutOfBoundsException, MemoryAccessException {
		return new HelperArgs(
			findRecentImmediateRegister(block, callOffset, 0x7b, 3),
			findRecentImmediateRegister(block, callOffset, 0x7a, 2),
			findRecentImmediateRegister(block, callOffset, 0x79, 1));
	}

	private Integer findRecentImmediateRegister(MemoryBlock block, long callOffset, int opcode, int register)
			throws AddressOutOfBoundsException, MemoryAccessException {
		long start = Math.max(0, callOffset - ASM246X_R3_SELECTED_ARGS_LOOKBACK);
		for (long offset = callOffset - 2; offset >= start; offset--) {
			if (getUnsignedByte(block, offset) != opcode) {
				continue;
			}
			if (registerMayHaveChanged(block, offset + 2, callOffset, register)) {
				return null;
			}
			return getUnsignedByte(block, offset + 1);
		}

		return null;
	}

	private boolean registerMayHaveChanged(MemoryBlock block, long startOffset, long endOffset, int register)
			throws AddressOutOfBoundsException, MemoryAccessException {
		int incOpcode = 0x08 + register;
		int decOpcode = 0x18 + register;
		int movFromAOpcode = 0xf8 + register;
		int movFromDirectOpcode = 0xa8 + register;
		int djnzOpcode = 0xd8 + register;
		int xchOpcode = 0xc8 + register;

		for (long offset = startOffset; offset < endOffset;) {
			int opcode = getUnsignedByte(block, offset);
			if (opcode == incOpcode || opcode == decOpcode || opcode == movFromAOpcode ||
					opcode == movFromDirectOpcode || opcode == djnzOpcode || opcode == xchOpcode) {
				return true;
			}

			if (opcode == 0x12 && offset + 2 < endOffset) {
				int target = (getUnsignedByte(block, offset + 1) << 8) | getUnsignedByte(block, offset + 2);
				if (target != ASM246X_R3_SELECTED_READ_DISPATCH &&
						target != ASM246X_R3_SELECTED_WRITE_DISPATCH) {
					return true;
				}
			}

			offset += instructionLengthForLocalScan(opcode);
		}

		return false;
	}

	private void addXdataLabel(Program program, Address address) throws InvalidInputException {
		addLabel(program, address, String.format("xdata_%05x", address.getOffset()));
	}

	private int instructionLengthForLocalScan(int opcode) {
		if (opcode == 0x02 || opcode == 0x12 || opcode == 0x75 || opcode == 0x85 ||
				opcode == 0x90 || opcode == 0xb4 || opcode == 0xb5 || opcode == 0xd5 ||
				opcode == 0x10 || opcode == 0x20 || opcode == 0x30 ||
				(opcode >= 0xb8 && opcode <= 0xbf)) {
			return 3;
		}

		if (opcode == 0x01 || opcode == 0x11 || opcode == 0x21 || opcode == 0x31 ||
				opcode == 0x41 || opcode == 0x51 || opcode == 0x61 || opcode == 0x71 ||
				opcode == 0x81 || opcode == 0x91 || opcode == 0xa1 || opcode == 0xb1 ||
				opcode == 0xc1 || opcode == 0xd1 || opcode == 0xe1 || opcode == 0xf1 ||
				opcode == 0x24 || opcode == 0x34 || opcode == 0x44 || opcode == 0x54 ||
				opcode == 0x64 || opcode == 0x94 ||
				opcode == 0x05 || opcode == 0x15 || opcode == 0x25 || opcode == 0x35 ||
				opcode == 0x45 || opcode == 0x55 || opcode == 0x65 || opcode == 0x74 ||
				opcode == 0x80 || opcode == 0x85 || opcode == 0x95 || opcode == 0xa5 ||
				opcode == 0xc0 || opcode == 0xd0 || opcode == 0xe5 || opcode == 0xf5 ||
				(opcode >= 0x40 && opcode <= 0x70 && (opcode & 0x0f) == 0) ||
				(opcode >= 0x78 && opcode <= 0x7f) ||
				(opcode >= 0xa8 && opcode <= 0xaf) ||
				(opcode >= 0xd8 && opcode <= 0xdf)) {
			return 2;
		}

		return 1;
	}

	/**
	 * Structures the inline tables behind every Keil C51 ?C?CCASE-style switch/case dispatch.
	 * The dispatcher (detected by its 8-byte prologue signature, address varies per firmware)
	 * pops its return address, which points at an inline table laid out immediately after each
	 * {@code LCALL dispatcher}:
	 * <pre>
	 *   records: { u8 handler_hi, u8 handler_lo, u8 case_val } * N  (sorted by case_val)
	 *   terminator: handler_hi == 0 AND handler_lo == 0
	 *   default: the 2 bytes after the terminator = { u8 default_hi, u8 default_lo }
	 * </pre>
	 * Handler/default addresses live in the same memory block as the table. For each call site
	 * this applies {@code CaseEntry[N]} + {@code CaseTableTail}, disassembles + references +
	 * labels every handler, and documents the site.
	 */
	private void analyzeC51SwitchTables(Program program, TaskMonitor monitor, MessageLog log)
			throws CancelledException {
		try {
			Set<Address> dispatchers = findC51SwitchDispatchers(program, monitor);
			if (dispatchers.isEmpty()) {
				return;
			}

			DataType caseEntryArrayElement = getOrCreateCaseEntryType(program);
			DataType caseTableTail = getOrCreateCaseTableTailType(program);

			int tableCount = 0;
			for (MemoryBlock block : program.getMemory().getBlocks()) {
				if (!isExecutableCodeBlock(block)) {
					continue;
				}
				tableCount += analyzeC51SwitchTablesInBlock(program, block, dispatchers,
					caseEntryArrayElement, caseTableTail, monitor, log);
			}

			log.appendMsg("ASMedia C51 switch analyzer: documented " + tableCount +
				" case tables across " + dispatchers.size() + " dispatcher(s).");
		} catch (AddressOutOfBoundsException | MemoryAccessException | InvalidInputException e) {
			log.appendMsg("ASMedia C51 switch analyzer failed: " + e.getMessage());
		}
	}

	/**
	 * Locates every C51 switch dispatcher by its prologue signature and records the set of
	 * call-target addresses callers actually {@code LCALL}. The signature can sit a few bytes
	 * past the call target (a shared preamble), so callers may target either the signature
	 * address itself or a slightly earlier function entry; both are recorded.
	 */
	private Set<Address> findC51SwitchDispatchers(Program program, TaskMonitor monitor)
			throws CancelledException, AddressOutOfBoundsException, MemoryAccessException,
			InvalidInputException {
		Set<Address> dispatchers = new HashSet<>();
		Listing listing = program.getListing();

		for (MemoryBlock block : program.getMemory().getBlocks()) {
			if (!isExecutableCodeBlock(block)) {
				continue;
			}

			long size = block.getSize();
			for (long offset = 0; offset + C51_SWITCH_SIGNATURE.length <= size; offset++) {
				monitor.checkCancelled();
				if (!matchesC51SwitchSignature(block, offset)) {
					continue;
				}

				Address signatureAddress = block.getStart().add(offset);
				ensureC51DispatcherFunction(program, listing, signatureAddress, monitor);
				dispatchers.add(signatureAddress);
			}
		}

		return dispatchers;
	}

	private boolean matchesC51SwitchSignature(MemoryBlock block, long offset)
			throws AddressOutOfBoundsException, MemoryAccessException {
		byte[] bytes = new byte[C51_SWITCH_SIGNATURE.length];
		block.getBytes(block.getStart().add(offset), bytes);
		// Mask the JNZ relative operand (the byte after 0x70 is not part of the signature).
		return signaturePrefixMatches(bytes, C51_SWITCH_SIGNATURE) ||
			signaturePrefixMatches(bytes, C51_SWITCH_SIGNATURE_ALT);
	}

	private boolean signaturePrefixMatches(byte[] bytes, byte[] signature) {
		for (int i = 0; i < signature.length; i++) {
			if (bytes[i] != signature[i]) {
				return false;
			}
		}
		return true;
	}

	private void ensureC51DispatcherFunction(Program program, Listing listing,
			Address signatureAddress, TaskMonitor monitor) throws InvalidInputException {
		// Anchor the dispatcher function at the enclosing entry callers actually LCALL, which may
		// be a few bytes before the signature (a shared preamble). Fall back to the signature.
		Address entry = signatureAddress;
		Function containing = listing.getFunctionContaining(signatureAddress);
		if (containing != null) {
			entry = containing.getEntryPoint();
		} else {
			Function created = ensureFunctionEntry(program, signatureAddress, monitor);
			if (created != null) {
				entry = created.getEntryPoint();
			}
		}

		Function dispatcher = listing.getFunctionAt(entry);
		if (dispatcher == null) {
			dispatcher = ensureFunctionEntry(program, entry, monitor);
		}
		if (dispatcher == null) {
			return;
		}

		if (!dispatcher.hasNoReturn()) {
			dispatcher.setNoReturn(true);
		}
		if (isGeneratedFunctionName(dispatcher.getName())) {
			renameFunctionOrAddLabel(program, entry, "c51_switch_dispatch");
		}
		setPlateCommentIfMissing(listing, entry,
			"Keil C51 ?C?CCASE switch/case dispatcher (never returns).\n" +
			"Pops its return address = pointer to an inline table after each LCALL:\n" +
			"  { u8 handler_hi, u8 handler_lo, u8 case_val } records (sorted by case_val),\n" +
			"  terminated by handler_hi==0 && handler_lo==0, then { default_hi, default_lo }.\n" +
			"JMP @A+DPTR to the matched (or default) handler in the table's memory block.");
	}

	private Function ensureFunctionEntry(Program program, Address address, TaskMonitor monitor)
			throws InvalidInputException {
		if (program.getListing().getInstructionAt(address) == null) {
			DisassembleCommand disassemble = new DisassembleCommand(address, null, true);
			disassemble.enableCodeAnalysis(false);
			disassemble.applyTo(program, monitor);
		}
		Function existing = program.getListing().getFunctionAt(address);
		if (existing != null) {
			return existing;
		}
		if (program.getListing().getFunctionContaining(address) != null) {
			return program.getListing().getFunctionContaining(address);
		}
		CreateFunctionCmd create = new CreateFunctionCmd(address);
		create.applyTo(program, monitor);
		return program.getListing().getFunctionAt(address);
	}

	private int analyzeC51SwitchTablesInBlock(Program program, MemoryBlock block,
			Set<Address> dispatchers, DataType caseEntryArrayElement, DataType caseTableTail,
			TaskMonitor monitor, MessageLog log)
			throws CancelledException, AddressOutOfBoundsException, MemoryAccessException,
			InvalidInputException {
		int count = 0;
		long size = block.getSize();

		for (long offset = 0; offset + 3 <= size; offset++) {
			monitor.checkCancelled();
			if (getUnsignedByte(block, offset) != 0x12) {
				continue;
			}

			int targetOffset = (getUnsignedByte(block, offset + 1) << 8) | getUnsignedByte(block, offset + 2);
			if (!callTargetIsC51Dispatcher(program, dispatchers, targetOffset)) {
				continue;
			}

			Address callAddress = block.getStart().add(offset);
			if (processC51SwitchTable(program, block, callAddress, caseEntryArrayElement,
					caseTableTail, monitor, log)) {
				count++;
			}
		}

		return count;
	}

	private boolean callTargetIsC51Dispatcher(Program program, Set<Address> dispatchers, int targetOffset)
			throws AddressOutOfBoundsException, MemoryAccessException {
		// A target is a dispatcher when its signature sits within a short forward window, so an
		// LCALL to the function entry (preamble) resolves the same as one to the signature.
		for (Address signatureAddress : dispatchers) {
			long sigOffset = signatureAddress.getOffset();
			if (targetOffset > sigOffset || sigOffset - targetOffset > C51_SWITCH_TARGET_SCAN_WINDOW) {
				continue;
			}

			MemoryBlock dispatcherBlock = program.getMemory().getBlock(signatureAddress);
			if (dispatcherBlock == null) {
				continue;
			}
			Address targetAddress = addressInBlock(dispatcherBlock, targetOffset);
			if (targetAddress == null || !dispatcherBlock.contains(targetAddress)) {
				continue;
			}
			return true;
		}
		return false;
	}

	private boolean processC51SwitchTable(Program program, MemoryBlock block, Address callAddress,
			DataType caseEntryArrayElement, DataType caseTableTail, TaskMonitor monitor,
			MessageLog log) throws CancelledException, AddressOutOfBoundsException,
			MemoryAccessException, InvalidInputException {
		long tableOffset = callAddress.getOffset() - block.getStart().getOffset() + 3;
		List<Integer> caseValues = new ArrayList<>();
		List<Address> handlerAddresses = new ArrayList<>();

		long cursor = tableOffset;
		int records = 0;
		while (true) {
			if (records > C51_SWITCH_MAX_RECORDS || cursor + 3 > block.getSize()) {
				log.appendMsg(String.format(
					"ASMedia C51 switch analyzer: skipping malformed table at %s (no terminator)",
					callAddress));
				return false;
			}

			int hi = getUnsignedByte(block, cursor);
			int lo = getUnsignedByte(block, cursor + 1);
			if (hi == 0 && lo == 0) {
				break;
			}

			Address handler = addressInBlock(block, (hi << 8) | lo);
			if (handler == null || !block.contains(handler)) {
				log.appendMsg(String.format(
					"ASMedia C51 switch analyzer: skipping table at %s (handler 0x%04x out of block)",
					callAddress, (hi << 8) | lo));
				return false;
			}
			caseValues.add(getUnsignedByte(block, cursor + 2));
			handlerAddresses.add(handler);
			records++;
			cursor += 3;
		}

		if (cursor + 4 > block.getSize()) {
			log.appendMsg(String.format(
				"ASMedia C51 switch analyzer: skipping table at %s (truncated default)", callAddress));
			return false;
		}

		int defaultHi = getUnsignedByte(block, cursor + 2);
		int defaultLo = getUnsignedByte(block, cursor + 3);
		Address defaultAddress = addressInBlock(block, (defaultHi << 8) | defaultLo);
		if (defaultAddress == null || !block.contains(defaultAddress)) {
			log.appendMsg(String.format(
				"ASMedia C51 switch analyzer: skipping table at %s (default 0x%04x out of block)",
				callAddress, (defaultHi << 8) | defaultLo));
			return false;
		}

		long tableLength = (long)records * 3 + 4;
		applyC51SwitchTableData(program, block, tableOffset, records, tableLength,
			caseEntryArrayElement, caseTableTail, monitor);
		labelC51SwitchHandlers(program, block, callAddress, tableOffset, caseValues, handlerAddresses,
			defaultAddress, monitor);
		return true;
	}

	private void applyC51SwitchTableData(Program program, MemoryBlock block, long tableOffset,
			int records, long tableLength, DataType caseEntryArrayElement, DataType caseTableTail,
			TaskMonitor monitor) throws CancelledException {
		Listing listing = program.getListing();
		Address tableStart = block.getStart().add(tableOffset);
		Address tableEnd = tableStart.add(tableLength - 1);
		listing.clearCodeUnits(tableStart, tableEnd, false, monitor);

		try {
			if (records > 0) {
				DataType entries = new ArrayDataType(caseEntryArrayElement, records,
					caseEntryArrayElement.getLength());
				listing.createData(tableStart, entries);
			}
			listing.createData(tableStart.add((long)records * 3), caseTableTail);
		} catch (ghidra.program.model.util.CodeUnitInsertionException e) {
			// Leave the cleared region as undefined bytes if the structure cannot be applied.
		}
	}

	private void labelC51SwitchHandlers(Program program, MemoryBlock block, Address callAddress,
			long tableOffset, List<Integer> caseValues, List<Address> handlerAddresses,
			Address defaultAddress, TaskMonitor monitor)
			throws InvalidInputException, CancelledException {
		ReferenceManager references = program.getReferenceManager();
		Listing listing = program.getListing();
		long callOffset = callAddress.getOffset();

		// Group cases that share a handler so the label can join them (e.g. _case_01_02).
		Map<Address, List<Integer>> casesByHandler = new HashMap<>();
		List<Address> handlerOrder = new ArrayList<>();
		for (int i = 0; i < handlerAddresses.size(); i++) {
			Address handler = handlerAddresses.get(i);
			List<Integer> list = casesByHandler.get(handler);
			if (list == null) {
				list = new ArrayList<>();
				casesByHandler.put(handler, list);
				handlerOrder.add(handler);
			}
			list.add(caseValues.get(i));
		}

		for (int i = 0; i < handlerAddresses.size(); i++) {
			Address entryAddress = block.getStart().add(tableOffset + (long)i * 3);
			disassembleC51Handler(program, handlerAddresses.get(i), monitor);
			addC51HandlerReference(references, entryAddress, handlerAddresses.get(i));
		}

		for (Address handler : handlerOrder) {
			StringBuilder caseLabel = new StringBuilder();
			for (Integer caseValue : casesByHandler.get(handler)) {
				if (caseLabel.length() > 0) {
					caseLabel.append('_');
				}
				caseLabel.append(String.format("%02x", caseValue));
			}
			addLabel(program, handler,
				String.format("sw%04x_case_%s", callOffset, caseLabel.toString()));
		}

		Address defaultEntryAddress = block.getStart().add(tableOffset + (long)caseValues.size() * 3 + 2);
		disassembleC51Handler(program, defaultAddress, monitor);
		addC51HandlerReference(references, defaultEntryAddress, defaultAddress);
		addLabel(program, defaultAddress, String.format("sw%04x_default", callOffset));

		setCommentIfMissing(listing, block.getStart().add(tableOffset), String.format(
			"C51 switch table: %d case(s) + default (dispatch via LCALL at %s)",
			caseValues.size(), callAddress));
	}

	private void disassembleC51Handler(Program program, Address handler, TaskMonitor monitor) {
		if (program.getListing().getInstructionAt(handler) != null) {
			return;
		}
		DisassembleCommand disassemble = new DisassembleCommand(handler, null, true);
		disassemble.enableCodeAnalysis(false);
		disassemble.applyTo(program, monitor);
	}

	private void addC51HandlerReference(ReferenceManager references, Address fromAddress,
			Address handler) {
		for (ghidra.program.model.symbol.Reference reference : references.getReferencesFrom(fromAddress)) {
			if (reference.getToAddress().equals(handler) && reference.getReferenceType() == RefType.DATA) {
				return;
			}
		}
		references.addMemoryReference(fromAddress, handler, RefType.DATA, SourceType.ANALYSIS, 0);
	}

	private DataType getOrCreateCaseEntryType(Program program) {
		DataTypeManager manager = program.getDataTypeManager();
		DataType existing = manager.getDataType("/CaseEntry");
		if (existing != null) {
			return existing;
		}
		StructureDataType entry = new StructureDataType("CaseEntry", 0, manager);
		entry.add(ByteDataType.dataType, 1, "handler_hi", "high byte of handler code address");
		entry.add(ByteDataType.dataType, 1, "handler_lo", "low byte of handler code address");
		entry.add(ByteDataType.dataType, 1, "case_val", "switch value selecting this handler");
		return manager.addDataType(entry, DataTypeConflictHandler.DEFAULT_HANDLER);
	}

	private DataType getOrCreateCaseTableTailType(Program program) {
		DataTypeManager manager = program.getDataTypeManager();
		DataType existing = manager.getDataType("/CaseTableTail");
		if (existing != null) {
			return existing;
		}
		StructureDataType tail = new StructureDataType("CaseTableTail", 0, manager);
		tail.add(WordDataType.dataType, 2, "sentinel", "0x0000 record terminator");
		tail.add(ByteDataType.dataType, 1, "default_hi", "high byte of default handler address");
		tail.add(ByteDataType.dataType, 1, "default_lo", "low byte of default handler address");
		return manager.addDataType(tail, DataTypeConflictHandler.DEFAULT_HANDLER);
	}

	private void setPlateCommentIfMissing(Listing listing, Address address, String comment) {
		if (listing.getComment(CommentType.PLATE, address) != null) {
			return;
		}
		listing.setComment(address, CommentType.PLATE, comment);
	}

	private int getUnsignedByte(MemoryBlock block, long offset)
			throws AddressOutOfBoundsException, MemoryAccessException {
		byte[] bytes = new byte[1];
		block.getBytes(block.getStart().add(offset), bytes);
		return bytes[0] & 0xff;
	}

	private void addLabel(Program program, Address address, String name) throws InvalidInputException {
		SymbolTable symbols = program.getSymbolTable();
		if (symbols.getGlobalSymbol(name, address) != null) {
			return;
		}

		symbols.createLabel(address, name, SourceType.ANALYSIS);
	}

	private void setCommentIfMissing(Listing listing, Address address, String comment) {
		if (listing.getComment(CommentType.EOL, address) != null) {
			return;
		}

		listing.setComment(address, CommentType.EOL, comment);
	}
}
