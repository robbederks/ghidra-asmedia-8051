// Verifies the ASM246x bridge import invariants used by fw_tinygrad.bin.

import java.math.BigInteger;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryBlockSourceInfo;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;

public class VerifyAsm246xImport extends GhidraScript {

	private static final int BANK_LOAD = 0x8000;

	@Override
	protected void run() throws Exception {
		Memory memory = currentProgram.getMemory();
		MemoryBlock common = checkBlock(memory, "CODE_COMMON", 0x0000, 0x8000, false);
		MemoryBlock bank0 = checkBlock(memory, "CODE_BANK0", 0x8000, 0x7f6b, false);
		MemoryBlock bank1 = checkBlock(memory, "CODE_BANK1", 0x8000, 0x7f6b, true);
		checkSfrBitBlocks(memory);

		checkBytes(common.getStart().add(0x061a), new int[] { 0x90, 0xa0, 0x66, 0x61, 0x11 });
		checkBytes(common.getStart().add(0x061f), new int[] { 0x90, 0xcb, 0x10, 0x61, 0x11 });
		checkBytes(common.getStart().add(0x0009), new int[] { 0x90, 0x00, 0x0a, 0xe0 });
		checkBytes(bank1Address(bank1, 0xe2b9),
			new int[] { 0x90, 0x0a, 0xa8, 0xef, 0xf0, 0xa3, 0xed, 0xf0, 0xa3, 0xeb, 0xf0 });
		checkBytes(bank1Address(bank1, 0xdfc0), new int[] { 0xe4, 0x90, 0x0a, 0xa2, 0xf0 });

		checkSymbol("bank0_dptr_trampoline", common.getStart().add(0x0300));
		checkSymbol("bank1_dptr_trampoline", common.getStart().add(0x0311));
		checkFunctionBody(common.getStart().add(0x0300), "bank0_dptr_trampoline",
			common.getStart().add(0x0310));
		checkFunctionBody(common.getStart().add(0x0311), "bank1_dptr_trampoline",
			common.getStart().add(0x0321));
		checkSymbol("bank1_a066", bank1Address(bank1, 0xa066));
		checkSymbol("bank1_cb10", bank1Address(bank1, 0xcb10));
		checkSymbol("bank0_c7a5", bank0Address(bank0, 0xc7a5));
		checkSymbol("bank0_e80a", bank0Address(bank0, 0xe80a));
		checkSymbol("bank1_a066_stub_061a", common.getStart().add(0x061a));
		checkSymbol("bank1_cb10_stub_061f", common.getStart().add(0x061f));
		checkSymbol("bank0_c7a5_stub_0507", common.getStart().add(0x0507));
		checkSymbol("bank0_e80a_stub_051b", common.getStart().add(0x051b));
		checkThunk(common.getStart().add(0x061a), "bank1_a066_stub_061a",
			bank1Address(bank1, 0xa066));
		checkThunk(common.getStart().add(0x061f), "bank1_cb10_stub_061f",
			bank1Address(bank1, 0xcb10));
		checkThunk(common.getStart().add(0x0507), "bank0_c7a5_stub_0507",
			bank0Address(bank0, 0xc7a5));
		checkThunk(common.getStart().add(0x051b), "bank0_e80a_stub_051b",
			bank0Address(bank0, 0xe80a));
		checkNoInstructionAt(common.getStart().add(0x010d));
		checkNoInstructionAt(common.getStart().add(0x0647));
		checkSymbol("r3_xdata_read_primitive", common.getStart().add(0x0ac1));
		checkSymbol("r3_xdata_write_primitive", common.getStart().add(0x0adc));
		checkSymbol("r3_read_dispatch", common.getStart().add(0x0bc8));
		checkSymbol("r3_write_dispatch", common.getStart().add(0x0be6));
		checkCommentContains(common.getStart().add(0x0300), "SFR96=0");
		checkCommentContains(common.getStart().add(0x0311), "SFR96=1");
		checkCommentContains(common.getStart().add(0x0ac1), "R2:R1 address, DPX=(R3-1)&0x7f");
		checkCommentContains(common.getStart().add(0x0adc), "A value, R2:R1 address, DPX=(R3-1)&0x7f");
		checkCommentContains(common.getStart().add(0x0bc8), "R3 selector, R2:R1 address, returns A");
		checkCommentContains(common.getStart().add(0x0bc8), "R3<0x80 selects XDATA");
		checkCommentContains(common.getStart().add(0x0be6), "A value, R3 selector, R2:R1 address");
		checkCommentContains(common.getStart().add(0x0be6), "R3<0x80 selects XDATA");
		checkBankedStubLabelCounts();

		checkReference(common.getStart().add(0x061a), bank1Address(bank1, 0xa066));
		checkReference(common.getStart().add(0x061f), bank1Address(bank1, 0xcb10));
		checkReference(common.getStart().add(0x0507), bank0Address(bank0, 0xc7a5));
		checkReference(common.getStart().add(0x051b), bank0Address(bank0, 0xe80a));
		checkReference(common.getStart().add(0x061d), common.getStart().add(0x0311),
			RefType.DATA);
		checkReference(common.getStart().add(0x050a), common.getStart().add(0x0300),
			RefType.DATA);
		checkNoFlowReferencesFrom(common.getStart().add(0x061d));
		checkNoFlowReferencesFrom(common.getStart().add(0x050a));
		checkReference(common.getStart().add(0x000c), extmemAddress(0x000a), RefType.READ);
		checkReference(common.getStart().add(0x2fe4), extmemAddress(0x0a59), RefType.WRITE);
		checkReference(common.getStart().add(0x2fec), extmemAddress(0x0a59), RefType.WRITE);
		checkReference(common.getStart().add(0x3013), extmemAddress(0x0a59), RefType.WRITE);
		checkReference(bank1Address(bank1, 0xdfc4), extmemAddress(0x0aa2), RefType.WRITE);
		checkReference(bank0Address(bank0, 0xa2c8), extmemAddress(0x11235), RefType.READ);
		checkReference(bank0Address(bank0, 0xa2d9), extmemAddress(0x11235), RefType.WRITE);
		checkCommentContains(common.getStart().add(0x000c), "XDATA read: EXTMEM:0x0000a");
		checkCommentContains(common.getStart().add(0x2fe4), "XDATA write: EXTMEM:0x00a59");
		checkCommentContains(common.getStart().add(0x2fec), "XDATA write: EXTMEM:0x00a59");
		checkCommentContains(common.getStart().add(0x3013), "XDATA write: EXTMEM:0x00a59");
		checkCommentContains(bank1Address(bank1, 0xdfc4), "XDATA write: EXTMEM:0x00aa2");
		checkCommentContains(bank0Address(bank0, 0xa2c8),
			"R3-selected read: R3=0x02, DPX=0x01, addr=0x1235");
		checkCommentContains(bank0Address(bank0, 0xa2d9),
			"R3-selected write: R3=0x02, DPX=0x01, addr=0x1235");
		checkSymbol("xdata_0000a", extmemAddress(0x0000a));
		checkSymbol("xdata_00a59", extmemAddress(0x00a59));
		checkSymbol("xdata_00aa2", extmemAddress(0x00aa2));
		checkSymbol("xdata_11235", extmemAddress(0x11235));
		checkNoSymbolPrefix("asm246x_");
		checkNoSymbolPrefix("asm8051_");
		checkNoSymbolPrefix("flow_");
		checkRegisterValue("xdataBankKnown", common.getStart().add(0x000c), 1);
		checkRegisterValue("xdataBank", common.getStart().add(0x000c), 0);
		checkRegisterValue("xdataBankKnown", common.getStart().add(0x2fe4), 1);
		checkRegisterValue("xdataBank", common.getStart().add(0x2fe4), 0);
		checkRegisterValue("xdataBankKnown", common.getStart().add(0x2fec), 1);
		checkRegisterValue("xdataBank", common.getStart().add(0x2fec), 0);
		checkRegisterValue("xdataBankKnown", common.getStart().add(0x3013), 1);
		checkRegisterValue("xdataBank", common.getStart().add(0x3013), 0);
		checkRegisterValue("xdataBankKnown", bank1Address(bank1, 0xdfc4), 1);
		checkRegisterValue("xdataBank", bank1Address(bank1, 0xdfc4), 0);

		println("ASM246x import verification passed.");
	}

	private MemoryBlock checkBlock(Memory memory, String name, long start, long size, boolean overlay)
			throws Exception {
		MemoryBlock block = memory.getBlock(name);
		if (block == null) {
			throw new Exception("missing block " + name);
		}
		if (block.getStart().getOffset() != start) {
			throw new Exception(name + " starts at 0x" + Long.toHexString(block.getStart().getOffset()));
		}
		if (block.getSize() != size) {
			throw new Exception(name + " size is 0x" + Long.toHexString(block.getSize()));
		}
		if (block.isOverlay() != overlay) {
			throw new Exception(name + " overlay=" + block.isOverlay());
		}
		println(String.format("%s start=0x%x size=0x%x overlay=%s",
			name, block.getStart().getOffset(), block.getSize(), block.isOverlay()));
		return block;
	}

	private void checkSfrBitBlocks(Memory memory) throws Exception {
		for (int sfr = 0x80; sfr <= 0xf8; sfr += 8) {
			String blockName = String.format("SFR_BITS_%02X", sfr);
			MemoryBlock block = memory.getBlock(blockName);
			if (block == null) {
				throw new Exception("missing SFR bit block " + blockName);
			}
			checkBlockAddress(block, "BITS", sfr, 8, false);
			checkMappedRange(block, "SFR", sfr);
		}

		checkSymbol("EA", currentProgram.getAddressFactory().getAddress("BITS:af"));
		checkSymbol("C", currentProgram.getAddressFactory().getAddress("BITS:d7"));
		checkOwner(memory, "BITS:af", "SFR_BITS_A8");
		checkOwner(memory, "BITS:d7", "SFR_BITS_D0");
	}

	private void checkBlockAddress(MemoryBlock block, String spaceName, long start, long size,
			boolean overlay) throws Exception {
		if (!block.getStart().getAddressSpace().getName().equals(spaceName)) {
			throw new Exception(block.getName() + " space is " + block.getStart().getAddressSpace().getName());
		}
		if (block.getStart().getOffset() != start) {
			throw new Exception(block.getName() + " starts at 0x" + Long.toHexString(block.getStart().getOffset()));
		}
		if (block.getSize() != size) {
			throw new Exception(block.getName() + " size is 0x" + Long.toHexString(block.getSize()));
		}
		if (block.isOverlay() != overlay) {
			throw new Exception(block.getName() + " overlay=" + block.isOverlay());
		}
	}

	private void checkMappedRange(MemoryBlock block, String mappedSpaceName, long mappedStart)
			throws Exception {
		for (MemoryBlockSourceInfo sourceInfo : block.getSourceInfos()) {
			if (sourceInfo.getMappedRange().isEmpty()) {
				continue;
			}
			AddressRange range = sourceInfo.getMappedRange().get();
			if (range.getMinAddress().getAddressSpace().getName().equals(mappedSpaceName) &&
					range.getMinAddress().getOffset() == mappedStart) {
				return;
			}
		}
		throw new Exception(block.getName() + " is not mapped to " + mappedSpaceName + ":0x" +
			Long.toHexString(mappedStart));
	}

	private void checkOwner(Memory memory, String addressString, String expectedBlockName) throws Exception {
		Address address = currentProgram.getAddressFactory().getAddress(addressString);
		MemoryBlock block = memory.getBlock(address);
		if (block == null || !block.getName().equals(expectedBlockName)) {
			throw new Exception(addressString + " owner is " + (block == null ? "<none>" : block.getName()));
		}
	}

	private Address bank1Address(MemoryBlock bank1, int codeAddress) throws Exception {
		return bank1.getStart().add(codeAddress - BANK_LOAD);
	}

	private Address bank0Address(MemoryBlock bank0, int codeAddress) throws Exception {
		return bank0.getStart().add(codeAddress - BANK_LOAD);
	}

	private Address extmemAddress(int offset) throws Exception {
		return currentProgram.getAddressFactory().getAddress("EXTMEM:0x" + Integer.toHexString(offset));
	}

	private void checkBytes(Address address, int[] expected) throws Exception {
		byte[] actual = new byte[expected.length];
		currentProgram.getMemory().getBytes(address, actual);
		for (int i = 0; i < expected.length; i++) {
			if ((actual[i] & 0xff) != expected[i]) {
				throw new Exception(String.format("byte mismatch at %s+%d: expected 0x%02x got 0x%02x",
					address, i, expected[i], actual[i] & 0xff));
			}
		}
	}

	private void checkSymbol(String name, Address address) throws Exception {
		SymbolTable symbols = currentProgram.getSymbolTable();
		Symbol symbol = symbols.getGlobalSymbol(name, address);
		if (symbol == null) {
			throw new Exception("missing symbol " + name + " at " + address);
		}
	}

	private void checkNoSymbolPrefix(String prefix) throws Exception {
		for (Symbol symbol : currentProgram.getSymbolTable().getAllSymbols(false)) {
			if (symbol.getName().startsWith(prefix)) {
				throw new Exception("unexpected generated symbol prefix " + prefix +
					" in " + symbol.getName() + " at " + symbol.getAddress());
			}
		}
	}

	private void checkFunctionName(Address address, String expectedName) throws Exception {
		if (currentProgram.getListing().getFunctionAt(address) == null) {
			throw new Exception("missing function at " + address);
		}
		String actualName = currentProgram.getListing().getFunctionAt(address).getName();
		if (!actualName.equals(expectedName)) {
			throw new Exception("function at " + address + " is " + actualName +
				", expected " + expectedName);
		}
	}

	private void checkFunctionReturns(Address address, String expectedName) throws Exception {
		Function function = currentProgram.getListing().getFunctionAt(address);
		if (function == null) {
			throw new Exception("missing function at " + address);
		}
		if (!function.getName().equals(expectedName)) {
			throw new Exception("function at " + address + " is " + function.getName() +
				", expected " + expectedName);
		}
		if (function.hasNoReturn()) {
			throw new Exception(expectedName + " is incorrectly marked no-return");
		}
	}

	private void checkFunctionBody(Address address, String expectedName, Address expectedEnd)
			throws Exception {
		checkFunctionReturns(address, expectedName);
		Function function = currentProgram.getListing().getFunctionAt(address);
		if (!function.getBody().contains(expectedEnd) ||
				function.getBody().contains(expectedEnd.add(1))) {
			throw new Exception("function " + expectedName + " at " + address +
				" is not bounded through " + expectedEnd);
		}
	}

	private void checkThunk(Address address, String expectedName, Address expectedTarget)
			throws Exception {
		Function function = currentProgram.getListing().getFunctionAt(address);
		if (function == null) {
			throw new Exception("missing function at " + address);
		}
		if (!function.getName().equals(expectedName)) {
			throw new Exception("function at " + address + " is " + function.getName() +
				", expected " + expectedName);
		}
		if (!function.isThunk()) {
			throw new Exception("function at " + address + " is not a thunk");
		}
		Function target = function.getThunkedFunction(true);
		if (target == null || !target.getEntryPoint().equals(expectedTarget)) {
			throw new Exception("thunk at " + address + " targets " +
				(target == null ? "<none>" : target.getEntryPoint()) + ", expected " + expectedTarget);
		}
		if (!function.getBody().contains(address.add(4)) || function.getBody().contains(address.add(5))) {
			throw new Exception("thunk at " + address + " is not bounded to the 5-byte dispatch stub");
		}
		Instruction jump = currentProgram.getListing().getInstructionAt(address.add(3));
		if (jump == null || jump.getFlowOverride() != FlowOverride.RETURN) {
			throw new Exception("thunk jump at " + address.add(3) + " has flow override " +
				(jump == null ? "<missing>" : jump.getFlowOverride()) + ", expected RETURN");
		}
	}

	private void checkInstructionAt(Address address) throws Exception {
		if (currentProgram.getListing().getInstructionAt(address) == null) {
			throw new Exception("missing instruction at " + address);
		}
	}

	private void checkNoInstructionAt(Address address) throws Exception {
		if (currentProgram.getListing().getInstructionAt(address) != null) {
			throw new Exception("unexpected instruction at " + address);
		}
	}

	private void checkDirectCallFallthrough(Address address, Address expectedFallthrough)
			throws Exception {
		Instruction instruction = currentProgram.getListing().getInstructionAt(address);
		if (instruction == null) {
			throw new Exception("missing call instruction at " + address);
		}
		String mnemonic = instruction.getMnemonicString().toUpperCase();
		if (!mnemonic.equals("LCALL") && !mnemonic.equals("ACALL")) {
			throw new Exception("instruction at " + address + " is " + mnemonic + ", expected direct call");
		}
		if (instruction.getFlowOverride() != FlowOverride.NONE) {
			throw new Exception("direct call at " + address + " has flow override " +
				instruction.getFlowOverride());
		}
		Address fallthrough = instruction.getFallThrough();
		if (fallthrough == null || !fallthrough.equals(expectedFallthrough)) {
			throw new Exception("direct call at " + address + " falls through to " + fallthrough +
				", expected " + expectedFallthrough);
		}
	}

	private void checkFunctionContains(Address functionMember, Address expectedMember) throws Exception {
		Function function = currentProgram.getListing().getFunctionContaining(functionMember);
		if (function == null) {
			throw new Exception("missing containing function at " + functionMember);
		}
		if (!function.getBody().contains(expectedMember)) {
			throw new Exception("function " + function.getName() + " at " +
				function.getEntryPoint() + " does not contain " + expectedMember);
		}
	}

	private void checkRegisterValue(String registerName, Address address, long expected) throws Exception {
		Register register = currentProgram.getProgramContext().getRegister(registerName);
		if (register == null) {
			throw new Exception("missing context register " + registerName);
		}
		RegisterValue value = currentProgram.getProgramContext().getRegisterValue(register, address);
		if (value == null || value.getUnsignedValue() == null ||
				!value.getUnsignedValue().equals(BigInteger.valueOf(expected))) {
			throw new Exception("context " + registerName + " at " + address + " is " +
				(value == null ? "<unset>" : value.getUnsignedValue()) + ", expected " + expected);
		}
	}

	private void checkCommentContains(Address address, String text) throws Exception {
		String comment = currentProgram.getListing().getComment(CommentType.EOL, address);
		if (comment == null || !comment.contains(text)) {
			throw new Exception("missing comment containing '" + text + "' at " + address);
		}
	}

	private void checkBankedStubLabelCounts() throws Exception {
		int bank0Count = 0;
		int bank1Count = 0;
		for (Symbol symbol : currentProgram.getSymbolTable().getAllSymbols(false)) {
			String name = symbol.getName();
			if (name.matches("bank0_[0-9a-f]{4}")) {
				bank0Count++;
			} else if (name.matches("bank1_[0-9a-f]{4}")) {
				bank1Count++;
			}
		}
		if (bank0Count != 102 || bank1Count != 59) {
			throw new Exception("banked stub label counts are bank0=" + bank0Count +
				" bank1=" + bank1Count);
		}
	}

	private void checkReference(Address from, Address to) throws Exception {
		ReferenceManager references = currentProgram.getReferenceManager();
		for (Reference reference : references.getReferencesFrom(from)) {
			if (reference.getToAddress().equals(to)) {
				return;
			}
		}
		throw new Exception("missing reference from " + from + " to " + to +
			"; existing: " + describeReferences(from) + "; comment: " +
			currentProgram.getListing().getComment(CommentType.EOL, from));
	}

	private void checkReference(Address from, Address to, RefType type) throws Exception {
		ReferenceManager references = currentProgram.getReferenceManager();
		for (Reference reference : references.getReferencesFrom(from)) {
			if (reference.getToAddress().equals(to) && reference.getReferenceType().equals(type)) {
				return;
			}
		}
		throw new Exception("missing " + type + " reference from " + from + " to " + to +
			"; existing: " + describeReferences(from) + "; comment: " +
			currentProgram.getListing().getComment(CommentType.EOL, from));
	}

	private void checkNoFlowReferencesFrom(Address from) throws Exception {
		ReferenceManager references = currentProgram.getReferenceManager();
		for (Reference reference : references.getReferencesFrom(from)) {
			if (reference.getReferenceType().isFlow()) {
				throw new Exception("unexpected flow reference from " + from + " to " +
					reference.getToAddress() + " type " + reference.getReferenceType());
			}
		}
	}

	private String describeReferences(Address from) {
		StringBuilder builder = new StringBuilder();
		ReferenceManager references = currentProgram.getReferenceManager();
		for (Reference reference : references.getReferencesFrom(from)) {
			if (builder.length() > 0) {
				builder.append(", ");
			}
			builder.append(reference.getReferenceType()).append("->").append(reference.getToAddress());
		}
		return builder.length() == 0 ? "<none>" : builder.toString();
	}
}
