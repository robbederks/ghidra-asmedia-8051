import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.Function;

import java.math.BigInteger;

public class DumpAsm246xDecomp extends GhidraScript {
	@Override
	protected void run() throws Exception {
		String[] args = getScriptArgs();
		if (args.length < 1) {
			throw new Exception("usage: DumpAsm246xDecomp <addr> [dpx-value]");
		}

		Address address = currentProgram.getAddressFactory().getAddress(args[0]);
		if (args.length >= 2) {
			Register dpx = currentProgram.getRegister("DPX");
			if (dpx == null) {
				throw new Exception("missing DPX register");
			}
			BigInteger value = parseInteger(args[1]);
			currentProgram.getProgramContext().setRegisterValue(address, address,
				new RegisterValue(dpx, value));
			println("set DPX=" + value + " at " + address);
		}

		Function function = getFunctionContaining(address);
		if (function == null) {
			throw new Exception("no function at " + address);
		}

		DecompInterface decompiler = new DecompInterface();
		decompiler.openProgram(currentProgram);
		DecompileResults results = decompiler.decompileFunction(function, 30, monitor);
		if (!results.decompileCompleted()) {
			throw new Exception(results.getErrorMessage());
		}
		println(results.getDecompiledFunction().getC());
	}

	private BigInteger parseInteger(String text) {
		if (text.startsWith("0x") || text.startsWith("0X")) {
			return new BigInteger(text.substring(2), 16);
		}
		return new BigInteger(text, 10);
	}
}
