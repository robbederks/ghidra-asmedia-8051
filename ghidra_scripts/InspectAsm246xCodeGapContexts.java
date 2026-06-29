// Dumps code units and incoming references around selected ASM246x uncovered ranges.

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRangeImpl;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;

public class InspectAsm246xCodeGapContexts extends GhidraScript {

	@Override
	protected void run() throws Exception {
		dumpRange("common_a036_gap", address("CODE", 0xa000), address("CODE", 0xa1a0));
		dumpRange("common_a7b4_source", address("CODE", 0xa780), address("CODE", 0xa7c0));
		dumpRange("bank1_c0c2_return_table_source", address("CODE_BANK1", 0xc0b8),
			address("CODE_BANK1", 0xc0d8));
		dumpRange("bank1_c7cf_gap", address("CODE_BANK1", 0xc7a0),
			address("CODE_BANK1", 0xc8d0));
	}

	private Address address(String spaceName, long offset) throws Exception {
		AddressSpace space = currentProgram.getAddressFactory().getAddressSpace(spaceName);
		if (space == null) {
			throw new Exception("missing address space " + spaceName);
		}
		return space.getAddress(offset);
	}

	private void dumpRange(String label, Address start, Address end) throws Exception {
		println("RANGE " + label + " " + start + "-" + end);
		dumpIncomingReferences(start, end);

		Address cursor = start;
		while (cursor.compareTo(end) <= 0) {
			CodeUnit codeUnit = currentProgram.getListing().getCodeUnitAt(cursor);
			Function function = currentProgram.getListing().getFunctionContaining(cursor);
			String functionName = function == null ? "<none>" : function.getName();
			if (codeUnit instanceof Instruction instruction) {
				printf("%s %-28s %-32s flow_override=%s bytes=%s refs_to=%s refs_from=%s\n",
					cursor, functionName, instruction.toString(),
					instruction.getFlowOverride(), bytesFor(cursor, instruction.getLength()), describeRefsTo(cursor),
					describeRefsFrom(cursor));
				cursor = cursor.add(instruction.getLength());
				continue;
			}
			printf("%s %-28s DB      %02x                       refs_to=%s refs_from=%s\n",
				cursor, functionName, currentProgram.getMemory().getByte(cursor) & 0xff,
				describeRefsTo(cursor), describeRefsFrom(cursor));
			cursor = cursor.next();
		}
	}

	private String bytesFor(Address address, int length) throws Exception {
		StringBuilder builder = new StringBuilder();
		for (int i = 0; i < length; i++) {
			if (i > 0) {
				builder.append(' ');
			}
			builder.append(String.format("%02x",
				currentProgram.getMemory().getByte(address.add(i)) & 0xff));
		}
		return builder.toString();
	}

	private void dumpIncomingReferences(Address start, Address end) {
		AddressRangeImpl range = new AddressRangeImpl(start, end);
		for (Address cursor = start; cursor.compareTo(end) <= 0; cursor = cursor.next()) {
			for (Reference reference : currentProgram.getReferenceManager().getReferencesTo(cursor)) {
				if (range.contains(reference.getFromAddress())) {
					continue;
				}
				printf("INREF to=%s from=%s type=%s\n", cursor, reference.getFromAddress(),
					reference.getReferenceType());
			}
		}
	}

	private String describeRefsTo(Address address) {
		StringBuilder builder = new StringBuilder();
		for (Reference reference : currentProgram.getReferenceManager().getReferencesTo(address)) {
			if (builder.length() > 0) {
				builder.append(',');
			}
			builder.append(reference.getFromAddress()).append(':').append(reference.getReferenceType());
		}
		return builder.length() == 0 ? "-" : builder.toString();
	}

	private String describeRefsFrom(Address address) {
		StringBuilder builder = new StringBuilder();
		for (Reference reference : currentProgram.getReferenceManager().getReferencesFrom(address)) {
			if (builder.length() > 0) {
				builder.append(',');
			}
			builder.append(reference.getToAddress()).append(':').append(reference.getReferenceType());
		}
		return builder.length() == 0 ? "-" : builder.toString();
	}
}
