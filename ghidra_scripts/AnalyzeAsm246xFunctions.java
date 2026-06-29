// Runs the ASMedia 8051 analyzer in explicit function-materialization mode.
//
// This is intentionally separate from AnalyzeAsm246xSafe.java. The default
// analyzer already creates the known bank-dispatch functions/thunks; this script
// additionally creates Ghidra Function objects for generic recovered targets and
// should be used only with Ghidra's generic repair/no-return analyzers disabled.

import asmedia8051.ASMedia8051Analyzer;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressIterator;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.mem.MemoryBlock;

public class AnalyzeAsm246xFunctions extends GhidraScript {

	@Override
	protected void run() throws Exception {
		int seedCount = disassembleEntryPoints();
		println("Seeded " + seedCount + " entry point(s).");

		ASMedia8051Analyzer analyzer = new ASMedia8051Analyzer(true);
		MessageLog log = new MessageLog();
		analyzer.added(currentProgram, memoryAddressSet(), monitor, log);
		println(log.toString());
		println("ASMedia 8051 function materialization complete.");
	}

	private int disassembleEntryPoints() throws Exception {
		int count = 0;
		AddressIterator entries = currentProgram.getSymbolTable().getExternalEntryPointIterator();
		while (entries.hasNext()) {
			if (disassembleSeed(entries.next())) {
				count++;
			}
		}
		if (count == 0) {
			Address fallback = firstExecutableAddress();
			if (fallback != null && disassembleSeed(fallback)) {
				count++;
			}
		}
		return count;
	}

	private boolean disassembleSeed(Address address) {
		if (currentProgram.getListing().getInstructionAt(address) != null) {
			return createSeedFunction(address);
		}
		DisassembleCommand command = new DisassembleCommand(address, null, true);
		command.enableCodeAnalysis(false);
		return command.applyTo(currentProgram, monitor) && createSeedFunction(address);
	}

	private boolean createSeedFunction(Address address) {
		if (currentProgram.getListing().getFunctionContaining(address) != null) {
			return true;
		}
		CreateFunctionCmd command = new CreateFunctionCmd(address);
		return command.applyTo(currentProgram, monitor);
	}

	private Address firstExecutableAddress() {
		for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
			if (block.isExecute()) {
				return block.getStart();
			}
		}
		return null;
	}

	private AddressSet memoryAddressSet() {
		AddressSet set = new AddressSet();
		for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
			set.add(block.getStart(), block.getEnd());
		}
		return set;
	}
}
