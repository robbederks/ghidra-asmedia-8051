import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.pcode.PcodeOp;

public class DumpAsm246xPcode extends GhidraScript {
	@Override
	protected void run() throws Exception {
		String[] args = getScriptArgs();
		if (args.length < 1) {
			throw new Exception("usage: DumpAsm246xPcode <addr>...");
		}

		for (String arg : args) {
			Address address = currentProgram.getAddressFactory().getAddress(arg);
			Instruction instruction = currentProgram.getListing().getInstructionAt(address);
			if (instruction == null) {
				println(address + ": no instruction");
				continue;
			}

			println(address + ": " + instruction);
			printContext(address, "xdataBankKnown");
			printContext(address, "xdataBank");
			for (PcodeOp op : instruction.getPcode()) {
				println("  " + op);
			}
		}
	}

	private void printContext(Address address, String registerName) {
		Register register = currentProgram.getProgramContext().getRegister(registerName);
		RegisterValue value = register == null ? null :
			currentProgram.getProgramContext().getRegisterValue(register, address);
		println("  " + registerName + "=" +
			(value == null || value.getUnsignedValue() == null ? "<unset>" : value.getUnsignedValue()));
	}
}
