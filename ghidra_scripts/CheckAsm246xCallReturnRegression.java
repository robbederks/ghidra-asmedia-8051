// Verifies that the ASMedia analyzer does not mark ordinary 8051 calls as call-return terminators.

import asmedia8051.ASMedia8051Analyzer;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;

public class CheckAsm246xCallReturnRegression extends GhidraScript {

	@Override
	protected void run() throws Exception {
		Address resetEntry = address("CODE:0x431a");
		Address resetCall = address("CODE:0x4323");
		Address resetFallthrough = address("CODE:0x4326");
		Address trampolineTarget = address("CODE:0x030a");
		Address r3SelectedReadCall = address("CODE:0xa2c8");
		Address bank1InlineCall = overlayAddress("CODE_BANK1", 0xc0c2);
		Address bank1InlineData = overlayAddress("CODE_BANK1", 0xc0ca);
		Address bank1CorrectStream = overlayAddress("CODE_BANK1", 0xc7be);
		Address bank1BadMidInstructionTarget = overlayAddress("CODE_BANK1", 0xc7c0);

		ensureDisassembled(resetEntry);
		ensureDisassembled(trampolineTarget);
		ensureDisassembled(r3SelectedReadCall);
		createFunction(resetEntry);
		createFunction(trampolineTarget);
		createFunction(r3SelectedReadCall);

		ASMedia8051Analyzer analyzer = new ASMedia8051Analyzer();
		MessageLog log = new MessageLog();
		analyzer.added(currentProgram, memoryAddressSet(), monitor, log);
		println(log.toString());

		checkOrdinaryDirectCall(resetCall, resetFallthrough);
		checkCallReturn(r3SelectedReadCall);
		checkCallReturn(bank1InlineCall);
		checkDataByte(bank1InlineData, 0xe1);
		checkNoFunctionAt(bank1BadMidInstructionTarget);
		checkInstruction(bank1CorrectStream, "LCALL", "0xd18c");
		checkFlowOverride(address("CODE:0x050a"), FlowOverride.RETURN);
		checkFlowOverride(address("CODE:0x061d"), FlowOverride.RETURN);
		checkNoFlowReferencesFrom(address("CODE:0x050a"));
		checkNoFlowReferencesFrom(address("CODE:0x061d"));
		println("ASM246x call-return regression check passed.");
	}

	private Address address(String addressString) throws Exception {
		Address address = currentProgram.getAddressFactory().getAddress(addressString);
		if (address == null) {
			throw new Exception("bad address " + addressString);
		}
		return address;
	}

	private Address overlayAddress(String blockName, long offset) throws Exception {
		MemoryBlock block = currentProgram.getMemory().getBlock(blockName);
		if (block == null) {
			throw new Exception("missing block " + blockName);
		}
		AddressSpace space = block.getStart().getAddressSpace();
		return space.getAddress(offset);
	}

	private void ensureDisassembled(Address address) throws Exception {
		if (currentProgram.getListing().getInstructionAt(address) != null) {
			return;
		}
		DisassembleCommand command = new DisassembleCommand(address, null, true);
		if (!command.applyTo(currentProgram, monitor)) {
			throw new Exception("failed to disassemble at " + address);
		}
	}

	private void createFunction(Address address) throws Exception {
		if (currentProgram.getListing().getFunctionContaining(address) != null) {
			return;
		}
		CreateFunctionCmd command = new CreateFunctionCmd(address);
		if (!command.applyTo(currentProgram, monitor)) {
			throw new Exception("failed to create function at " + address);
		}
	}

	private void checkOrdinaryDirectCall(Address callAddress, Address expectedFallthrough)
			throws Exception {
		Instruction instruction = currentProgram.getListing().getInstructionAt(callAddress);
		if (instruction == null) {
			throw new Exception("missing instruction at " + callAddress);
		}
		String mnemonic = instruction.getMnemonicString().toUpperCase();
		if (!mnemonic.equals("LCALL") && !mnemonic.equals("ACALL")) {
			throw new Exception("instruction at " + callAddress + " is " + mnemonic +
				", expected direct call");
		}
		if (instruction.getFlowOverride() != FlowOverride.NONE) {
			throw new Exception("direct call at " + callAddress + " has flow override " +
				instruction.getFlowOverride());
		}
		Address fallthrough = instruction.getFallThrough();
		if (fallthrough == null || !fallthrough.equals(expectedFallthrough)) {
			throw new Exception("direct call at " + callAddress + " falls through to " +
				fallthrough + ", expected " + expectedFallthrough);
		}
	}

	private void checkCallReturn(Address callAddress) throws Exception {
		Instruction instruction = currentProgram.getListing().getInstructionAt(callAddress);
		if (instruction == null) {
			throw new Exception("missing instruction at " + callAddress);
		}
		String mnemonic = instruction.getMnemonicString().toUpperCase();
		if (!mnemonic.equals("LCALL") && !mnemonic.equals("ACALL")) {
			throw new Exception("instruction at " + callAddress + " is " + mnemonic +
				", expected direct call");
		}
		if (instruction.getFlowOverride() != FlowOverride.CALL_RETURN) {
			throw new Exception("direct call at " + callAddress + " has flow override " +
				instruction.getFlowOverride() + ", expected CALL_RETURN");
		}
	}

	private void checkDataByte(Address address, int expected) throws Exception {
		CodeUnit codeUnit = currentProgram.getListing().getCodeUnitAt(address);
		if (codeUnit instanceof Instruction) {
			throw new Exception("unexpected instruction at inline-data byte " + address);
		}
		int actual = currentProgram.getMemory().getByte(address) & 0xff;
		if (actual != expected) {
			throw new Exception(String.format("byte at %s is 0x%02x, expected 0x%02x",
				address, actual, expected));
		}
	}

	private void checkNoFunctionAt(Address address) throws Exception {
		Function function = currentProgram.getListing().getFunctionAt(address);
		if (function != null) {
			throw new Exception("unexpected function at " + address + ": " + function.getName());
		}
	}

	private void checkInstruction(Address address, String expectedMnemonic, String operandSubstring)
			throws Exception {
		Instruction instruction = currentProgram.getListing().getInstructionAt(address);
		if (instruction == null) {
			throw new Exception("missing instruction at " + address);
		}
		if (!instruction.getMnemonicString().equalsIgnoreCase(expectedMnemonic) ||
				!instruction.toString().contains(operandSubstring)) {
			throw new Exception("instruction at " + address + " is " + instruction +
				", expected " + expectedMnemonic + " containing " + operandSubstring);
		}
	}

	private void checkFlowOverride(Address address, FlowOverride expected) throws Exception {
		Instruction instruction = currentProgram.getListing().getInstructionAt(address);
		if (instruction == null) {
			throw new Exception("missing instruction at " + address);
		}
		if (instruction.getFlowOverride() != expected) {
			throw new Exception("instruction at " + address + " has flow override " +
				instruction.getFlowOverride() + ", expected " + expected);
		}
	}

	private void checkNoFlowReferencesFrom(Address address) throws Exception {
		for (Reference reference : currentProgram.getReferenceManager().getReferencesFrom(address)) {
			if (reference.getReferenceType().isFlow()) {
				throw new Exception("unexpected flow reference from " + address + " to " +
					reference.getToAddress() + " type " + reference.getReferenceType());
			}
		}
	}

	private AddressSet memoryAddressSet() {
		AddressSet set = new AddressSet();
		for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
			set.add(block.getStart(), block.getEnd());
		}
		return set;
	}
}
