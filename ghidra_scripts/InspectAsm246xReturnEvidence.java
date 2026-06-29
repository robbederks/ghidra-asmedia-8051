// Dumps return/no-return state for selected ASM246x helper functions.

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.symbol.Reference;

public class InspectAsm246xReturnEvidence extends GhidraScript {

	@Override
	protected void run() throws Exception {
		dumpFunction("r3_read_dispatch", address("CODE", 0x0bc8));
		dumpFunction("r3_write_dispatch", address("CODE", 0x0be6));
		dumpFunction("common_538d", address("CODE", 0x538d));
		dumpFunction("bank1_d18c", address("CODE_BANK1", 0xd18c));
		dumpFunction("bank1_c735", address("CODE_BANK1", 0xc735));
	}

	private Address address(String spaceName, long offset) throws Exception {
		AddressSpace space = currentProgram.getAddressFactory().getAddressSpace(spaceName);
		if (space == null) {
			throw new Exception("missing address space " + spaceName);
		}
		return space.getAddress(offset);
	}

	private void dumpFunction(String label, Address address) throws Exception {
		Function function = currentProgram.getListing().getFunctionContaining(address);
		if (function == null) {
			printf("RETINFO %s %s function=<none>\n", label, address);
			return;
		}
		printf("RETINFO %s %s function=%s entry=%s noReturn=%s body=%s\n",
			label, address, function.getName(), function.getEntryPoint(), function.hasNoReturn(),
			function.getBody());

		int count = 0;
		InstructionIterator instructions =
			currentProgram.getListing().getInstructions(function.getBody(), true);
		while (instructions.hasNext() && count < 24) {
			Instruction instruction = instructions.next();
			printf("  %s %-24s flow=%s override=%s refs_from=%s\n", instruction.getAddress(),
				instruction.toString(), instruction.getFlowType(), instruction.getFlowOverride(),
				describeRefsFrom(instruction));
			count++;
		}
		printf("  shown=%d\n", count);
	}

	private String describeRefsFrom(Instruction instruction) {
		StringBuilder builder = new StringBuilder();
		for (Reference reference :
				currentProgram.getReferenceManager().getReferencesFrom(instruction.getAddress())) {
			if (builder.length() > 0) {
				builder.append(',');
			}
			builder.append(reference.getToAddress()).append(':').append(reference.getReferenceType());
		}
		return builder.length() == 0 ? "-" : builder.toString();
	}
}
