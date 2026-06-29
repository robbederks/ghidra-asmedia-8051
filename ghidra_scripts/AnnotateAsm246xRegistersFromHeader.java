// Imports XDATA register labels from handmade/src/include/registers.h.
//
// Default input:
//   /home/batman/asm2464pd-firmware-usb4-fresh/src/include/registers.h
//
// Optional first script argument: alternate registers.h path.

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolTable;

public class AnnotateAsm246xRegistersFromHeader extends GhidraScript {

	private static final String DEFAULT_REGISTERS_H =
		"/home/batman/asm2464pd-firmware-usb4-fresh/src/include/registers.h";

	private static final Pattern XDATA_REG = Pattern.compile(
		"^\\s*#define\\s+(REG_[A-Za-z0-9_]+)\\s+XDATA_REG(8|16|32|8V|16V|32V)\\(0x([0-9A-Fa-f]+)\\)\\s*(?:/\\*\\s*(.*?)\\s*\\*/)?");
	private static final Pattern USB4_DPX1_REG = Pattern.compile(
		"^\\s*#define\\s+(USB4_DPX1_[A-Za-z0-9_]+)\\s+0x([0-9A-Fa-f]+)\\s*(?:/\\*\\s*(.*?)\\s*\\*/)?");

	@Override
	protected void run() throws Exception {
		String[] args = getScriptArgs();
		Path registersHeader = Path.of(args.length > 0 ? args[0] : DEFAULT_REGISTERS_H);
		List<String> lines = Files.readAllLines(registersHeader);
		AddressSpace extmem = currentProgram.getAddressFactory().getAddressSpace("EXTMEM");
		if (extmem == null) {
			throw new Exception("program has no EXTMEM address space");
		}

		Stats stats = new Stats();
		Set<String> seenNameAddressPairs = new HashSet<>();
		for (int i = 0; i < lines.size(); i++) {
			String line = lines.get(i);
			Matcher xdata = XDATA_REG.matcher(line);
			if (xdata.find()) {
				String name = xdata.group(1);
				String width = xdata.group(2);
				long offset = Long.parseLong(xdata.group(3), 16);
				String inlineComment = xdata.group(4);
				annotate(extmem.getAddress(offset), name,
					"registers.h:" + (i + 1) + " XDATA_REG" + width +
						commentSuffix(inlineComment),
					seenNameAddressPairs, stats);
				continue;
			}

			Matcher dpx1 = USB4_DPX1_REG.matcher(line);
			if (dpx1.find()) {
				String name = dpx1.group(1);
				long registerOffset = Long.parseLong(dpx1.group(2), 16);
				String inlineComment = dpx1.group(3);
				annotate(extmem.getAddress(0x10000L | registerOffset), name,
					String.format("registers.h:%d DPX=1 sideband register 0x%04x%s",
						i + 1, registerOffset, commentSuffix(inlineComment)),
					seenNameAddressPairs, stats);
			}
		}

		printf("Annotated ASM246x registers from %s: labels=%d skipped=%d comments=%d failed=%d\n",
			registersHeader, stats.labels, stats.skipped, stats.comments, stats.failed);
	}

	private String commentSuffix(String inlineComment) {
		if (inlineComment == null || inlineComment.isBlank()) {
			return "";
		}
		return ": " + inlineComment.strip();
	}

	private void annotate(Address address, String name, String comment,
			Set<String> seenNameAddressPairs, Stats stats) {
		if (address == null || !currentProgram.getMemory().contains(address)) {
			stats.failed++;
			return;
		}

		String key = name + "@" + address;
		if (!seenNameAddressPairs.add(key)) {
			stats.skipped++;
			return;
		}

		try {
			SymbolTable symbols = currentProgram.getSymbolTable();
			Symbol existing = symbols.getGlobalSymbol(name, address);
			if (existing == null) {
				symbols.createLabel(address, name, SourceType.USER_DEFINED);
				stats.labels++;
			} else {
				stats.skipped++;
			}

			String oldComment = currentProgram.getListing().getComment(CommentType.PLATE, address);
			if (oldComment == null || oldComment.isBlank()) {
				currentProgram.getListing().setComment(address, CommentType.PLATE, comment);
				stats.comments++;
			} else if (!oldComment.contains(name) && !oldComment.contains(comment)) {
				currentProgram.getListing().setComment(address, CommentType.PLATE,
					oldComment + "\n" + comment);
				stats.comments++;
			}
		} catch (Exception e) {
			printf("Failed to annotate %s at %s: %s\n", name, address, e.getMessage());
			stats.failed++;
		}
	}

	private static class Stats {
		int labels;
		int skipped;
		int comments;
		int failed;
	}
}
