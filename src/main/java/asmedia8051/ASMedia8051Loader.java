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

import java.io.IOException;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.zip.CRC32;

import ghidra.app.util.MemoryBlockUtils;
import ghidra.app.util.Option;
import ghidra.app.util.OptionUtils;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.opinion.AbstractProgramWrapperLoader;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.app.util.opinion.Loader;
import ghidra.framework.model.DomainObject;
import ghidra.framework.store.LockException;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.flatapi.FlatProgramAPI;
import ghidra.program.model.address.AddressOverflowException;
import ghidra.program.model.lang.LanguageCompilerSpecPair;
import ghidra.program.model.lang.Register;
import ghidra.program.model.lang.RegisterValue;
import ghidra.program.model.listing.ContextChangeException;
import ghidra.program.model.listing.Program;
import ghidra.program.model.listing.ProgramContext;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.mem.MemoryConflictException;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * A loader for ASMedia 8051 firmware images. This class handles the parsing and memory layout
 * of firmware binaries based on detected firmware types (e.g., Promontory, Flash Image, or Raw Binary).
 */
public class ASMedia8051Loader extends AbstractProgramWrapperLoader {

	private final static String FIRMWARE_TYPE_OPTION_NAME = "Firmware Type";
	private final static ASMediaFirmwareType FIRMWARE_TYPE_OPTION_DEFAULT = ASMediaFirmwareType.AUTO;

	private final static long BRIDGE_WRAPPER_HEADER_SIZE = 4;
	private final static long BRIDGE_WRAPPER_FOOTER_SIZE = 6;
	private final static int BRIDGE_WRAPPER_MARKER = 0xa5;

	private final static long ASM246X_BODY_LENGTH = 0x17ed6;
	private final static long ASM246X_COMMON_SIZE = 0x8000;
	private final static long ASM246X_BANK_SIZE = 0x7f6b;
	private final static long ASM246X_BANK0_BODY_OFFSET = ASM246X_COMMON_SIZE;
	private final static long ASM246X_BANK1_BODY_OFFSET = ASM246X_COMMON_SIZE + ASM246X_BANK_SIZE;
	private final static long ASM246X_BANK_LOAD_ADDRESS = 0x8000;
	private final static long ASM246X_DIRECT_MOVX_SCAN_LIMIT = 32;

	@Override
	public String getName() {
		return "ASMedia 8051 Firmware";
	}

	@Override
	public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
		List<LoadSpec> loadSpecs = new ArrayList<>();

		String fileName = provider.getName();
		if (fileName != null && fileName.endsWith(".bin")) {
			loadSpecs.add(new LoadSpec(this, 0, new LanguageCompilerSpecPair("ASMedia-8051:LE:24:default", "default"), true));
		}

		return loadSpecs;
	}

	private void loadFlashImage(ByteProvider provider, Program program, TaskMonitor monitor, MessageLog log)
			throws CancelledException, IOException {
		long bodyOffset = ASMediaUtils.littleEndianToLong(provider.readBytes(4, 2)) + 5;

		byte[] headerMagic = provider.readBytes(6, 10);

		String asciiString = ASMediaUtils.toAscii(headerMagic);
		String hexString = ASMediaUtils.toHex(headerMagic);
		ASMediaXhcType type = ASMediaXhcType.getFromRcfgPlatformId(headerMagic);

		log.appendMsg("Platform detected from ROM config: " + type.toString() + " ( \"" + asciiString + "\" / [" + hexString + "] )");

		ASMediaXhcMetadata.RcfgChipMetadata rcfgMetadata = ASMediaXhcMetadata.getRcfgChipMetadata(type);
		long codeLen = ASMediaUtils.littleEndianToLong(provider.readBytes(bodyOffset, rcfgMetadata.codeLenSize()));
		long offset = bodyOffset + rcfgMetadata.codeLenSize();

		loadRawBinary(provider, offset, codeLen, type, program, monitor, log);
	}

	private void loadPromontoryImage(ByteProvider provider, Program program, TaskMonitor monitor, MessageLog log)
			throws CancelledException, IOException {
		long bodyLen = ASMediaUtils.littleEndianToLong(provider.readBytes(4, 4)) - 12;
		long codeLen = bodyLen - (bodyLen & 0xff);  // Exclude the signature, if present

		loadRawBinary(provider, 12, codeLen, ASMediaXhcType.UNKNOWN, program, monitor, log);
	}

	private long getWrappedBridgeBodyLength(ByteProvider provider) throws IOException {
		if (provider.length() < BRIDGE_WRAPPER_HEADER_SIZE + BRIDGE_WRAPPER_FOOTER_SIZE) {
			return -1;
		}

		long bodyLength = ASMediaUtils.littleEndianToLong(provider.readBytes(0, 4));
		long expectedLength = BRIDGE_WRAPPER_HEADER_SIZE + bodyLength + BRIDGE_WRAPPER_FOOTER_SIZE;
		if (provider.length() != expectedLength) {
			return -1;
		}

		return bodyLength;
	}

	private boolean hasValidWrappedBridgeFooter(ByteProvider provider, long bodyLength) throws IOException {
		long footerOffset = BRIDGE_WRAPPER_HEADER_SIZE + bodyLength;
		byte[] footer = provider.readBytes(footerOffset, BRIDGE_WRAPPER_FOOTER_SIZE);
		if ((footer[0] & 0xff) != BRIDGE_WRAPPER_MARKER) {
			return false;
		}

		byte[] body = provider.readBytes(BRIDGE_WRAPPER_HEADER_SIZE, bodyLength);
		int checksum = 0;
		CRC32 crc32 = new CRC32();
		crc32.update(body);
		for (byte b : body) {
			checksum = (checksum + (b & 0xff)) & 0xff;
		}

		long expectedCrc = ASMediaUtils.littleEndianToLong(Arrays.copyOfRange(footer, 2, 6));
		return checksum == (footer[1] & 0xff) && crc32.getValue() == expectedCrc;
	}

	private boolean isAsm246xBridgeImage(ByteProvider provider) throws IOException {
		long bodyLength = getWrappedBridgeBodyLength(provider);
		if (bodyLength != ASM246X_BODY_LENGTH) {
			return false;
		}

		return hasValidWrappedBridgeFooter(provider, bodyLength);
	}

	private MemoryBlock createCodeBlock(Memory mem, String name, FlatProgramAPI api, FileBytes fileBytes,
			long fileBytesOffset, long loadAddress, long length, boolean overlay)
			throws AddressOverflowException, LockException, MemoryConflictException {
		MemoryBlock block = mem.createInitializedBlock(name, api.toAddr("CODE:0x" + Long.toHexString(loadAddress)),
			fileBytes, fileBytesOffset, length, overlay);
		block.setPermissions(true, false, true);
		block.setVolatile(false);
		return block;
	}

	private void loadDefaultXramAndMmio(Program program, ASMediaXhcType type, FlatProgramAPI api)
			throws AddressOverflowException, LockException, MemoryConflictException {
		Memory mem = program.getMemory();
		ASMediaXhcMetadata.FwChipMetadata metadata = ASMediaXhcMetadata.getFwChipMetadata(type);

		for (ASMediaXhcMetadata.MemoryRegion region : metadata.regions()) {
			MemoryBlock block = mem.createUninitializedBlock(region.name(),
				api.toAddr("EXTMEM:0x" + Long.toHexString(region.baseAddress())), region.size(), false);
			block.setPermissions(true, true, false);
			block.setVolatile(true);
		}
	}

	private void loadAsm246xBridgeImage(ByteProvider provider, Program program, TaskMonitor monitor, MessageLog log)
			throws CancelledException, IOException {
		long bodyLength = getWrappedBridgeBodyLength(provider);
		if (bodyLength != ASM246X_BODY_LENGTH || !hasValidWrappedBridgeFooter(provider, bodyLength)) {
			throw new IOException("Binary is not a valid ASM246x USB-to-NVMe bridge firmware image.");
		}

		Memory mem = program.getMemory();
		FlatProgramAPI api = new FlatProgramAPI(program);
		FileBytes fileBytes = MemoryBlockUtils.createFileBytes(program, provider, BRIDGE_WRAPPER_HEADER_SIZE,
			bodyLength, monitor);

		try {
			MemoryBlock common = createCodeBlock(mem, "CODE_COMMON", api, fileBytes, 0, 0x0000,
				ASM246X_COMMON_SIZE, false);
			MemoryBlock bank0 = createCodeBlock(mem, "CODE_BANK0", api, fileBytes, ASM246X_BANK0_BODY_OFFSET,
				ASM246X_BANK_LOAD_ADDRESS, ASM246X_BANK_SIZE, false);
			MemoryBlock bank1 = createCodeBlock(mem, "CODE_BANK1", api, fileBytes, ASM246X_BANK1_BODY_OFFSET,
				ASM246X_BANK_LOAD_ADDRESS, ASM246X_BANK_SIZE, true);

			loadDefaultXramAndMmio(program, ASMediaXhcType.UNKNOWN, api);

			byte[] body = provider.readBytes(BRIDGE_WRAPPER_HEADER_SIZE, bodyLength);
			int movxContextCount = markAsm246xDirectMovxXdataBank0(program, body, common, 0,
				ASM246X_COMMON_SIZE);
			movxContextCount += markAsm246xDirectMovxXdataBank0(program, body, bank0,
				ASM246X_BANK0_BODY_OFFSET, ASM246X_BANK_SIZE);
			movxContextCount += markAsm246xDirectMovxXdataBank0(program, body, bank1,
				ASM246X_BANK1_BODY_OFFSET, ASM246X_BANK_SIZE);

			log.appendMsg(String.format(
				"Loaded ASM246x bridge image: body=0x%x, common=0x%x, upper banks=2 * 0x%x at CODE:0x%x; xdata-bank contexts=%d",
				bodyLength, ASM246X_COMMON_SIZE, ASM246X_BANK_SIZE, ASM246X_BANK_LOAD_ADDRESS,
				movxContextCount));
		} catch (AddressOverflowException | LockException | MemoryConflictException |
				ContextChangeException e) {
			throw new IOException(e);
		}
	}

	private int markAsm246xDirectMovxXdataBank0(Program program, byte[] body, MemoryBlock block,
			long bodyOffset, long blockLength) throws AddressOverflowException, ContextChangeException {
		ProgramContext context = program.getProgramContext();
		Register knownRegister = context.getRegister("xdataBankKnown");
		Register bankRegister = context.getRegister("xdataBank");
		if (knownRegister == null || bankRegister == null) {
			return 0;
		}

		int count = 0;
		Set<Long> markedOffsets = new HashSet<>();
		for (long offset = 0; offset + 3 <= blockLength; offset++) {
			int bodyIndex = (int)(bodyOffset + offset);
			if ((body[bodyIndex] & 0xff) != 0x90) {
				continue;
			}
			count += markAsm246xDirectMovxXdataBank0FromDptr(context, knownRegister, bankRegister,
				block, body, bodyOffset, blockLength, offset, markedOffsets);
		}
		return count;
	}

	private int markAsm246xDirectMovxXdataBank0FromDptr(ProgramContext context, Register knownRegister,
			Register bankRegister, MemoryBlock block, byte[] body, long bodyOffset, long blockLength,
			long dptrOffset, Set<Long> markedOffsets)
			throws AddressOverflowException, ContextChangeException {
		long scanOffset = dptrOffset + 3;
		long scanLimit = Math.min(blockLength, dptrOffset + ASM246X_DIRECT_MOVX_SCAN_LIMIT);
		int count = 0;

		while (scanOffset < scanLimit) {
			int bodyIndex = (int)(bodyOffset + scanOffset);
			int opcode = ASMedia8051InstructionInfo.unsignedByte(body, bodyIndex);

			if (opcode == 0x90) {
				break;
			}
			if (opcode == 0xe0 || opcode == 0xf0) {
				if (markedOffsets.add(scanOffset)) {
					ghidra.program.model.address.Address movxAddress = block.getStart().add(scanOffset);
					context.setRegisterValue(movxAddress, movxAddress,
						new RegisterValue(knownRegister, BigInteger.ONE));
					context.setRegisterValue(movxAddress, movxAddress,
						new RegisterValue(bankRegister, BigInteger.ZERO));
					count++;
				}
				scanOffset++;
				continue;
			}
			if (opcode == 0xa3) {
				scanOffset++;
				continue;
			}
			if (ASMedia8051InstructionInfo.isControlFlowBoundary(opcode) ||
					ASMedia8051InstructionInfo.clobbersDptrOrDpx(body, bodyIndex, body.length)) {
				break;
			}

			int length = ASMedia8051InstructionInfo.length(opcode);
			if (length <= 0 || scanOffset + length > blockLength) {
				break;
			}
			scanOffset += length;
		}

		return count;
	}

	private void loadRawBinary(ByteProvider provider, Program program, TaskMonitor monitor, MessageLog log)
			throws CancelledException, IOException {
		loadRawBinary(provider, 0, provider.length(), ASMediaXhcType.UNKNOWN, program, monitor, log);
	}

	private void loadRawBinary(ByteProvider provider, long offset, long length, ASMediaXhcType identifiedType,
			Program program, TaskMonitor monitor, MessageLog log) throws CancelledException, IOException {
		Memory mem = program.getMemory();
		FlatProgramAPI api = new FlatProgramAPI(program);
		FileBytes fileBytes = MemoryBlockUtils.createFileBytes(program, provider, offset, length, monitor);

		long fileSize = fileBytes.getSize();

		try {
			// Load the CODE blocks.

			// First 0xC000 bytes are the common bank.
			int firstChunkSize = Math.min(0xC000, (int)fileSize);
			createCodeBlock(mem, "BANK_COM", api, fileBytes, 0, 0x0000, firstChunkSize, false);

			// Remaining bytes in 0x4000 chunks.
			long remainingSize = fileSize - firstChunkSize;
			int bankCount = (int)(remainingSize / 0x4000);
			if (remainingSize % 0x4000 > 0) {
				bankCount += 1;
			}
			long offsetInFile = firstChunkSize;
			for (int i = 0; i < bankCount; i++) {
				int chunkSize = Math.min(0x4000, (int)(fileSize - offsetInFile));
				createCodeBlock(mem, "BANK_" + i, api, fileBytes, offsetInFile, 0xC000, chunkSize, i > 0);

				offsetInFile += chunkSize;
			}

			ASMediaXhcType type = identifiedType;
			if (type == ASMediaXhcType.UNKNOWN) {
				// Read firmware platform ID
				byte[] platformIdBytes = provider.readBytes(offset + 0x87, 8);

				// Get the chip type from the firmware platform ID
				type = ASMediaXhcType.getFromFwPlatformId(platformIdBytes);

				// Tell the user what platform was detected
				String platformIdString = ASMediaUtils.toAscii(platformIdBytes);
				String platformIdHex = ASMediaUtils.toHex(platformIdBytes);
				log.appendMsg("Platform detected from firmware: " + type.toString() + " ( \"" + platformIdString + "\" / [" + platformIdHex + "] )");
			}

			loadDefaultXramAndMmio(program, type, api);

		} catch (AddressOverflowException | LockException | MemoryConflictException e) {
			throw new IOException(e);
		}
	}

	@Override
	protected void load(Program program, ImporterSettings settings)
			throws CancelledException, IOException {
		ByteProvider provider = settings.provider();
		TaskMonitor monitor = settings.monitor();
		MessageLog log = settings.log();

		boolean hasPromontoryMagic = false;
		if (provider.length() >= 4) {
			byte[] pt_magic = provider.readBytes(0, 4);
			hasPromontoryMagic = Arrays.equals(pt_magic, ASMediaUtils.toBytes("_PT_"));
		}

		boolean hasRcfgMagic = false;
		if (provider.length() >= 16) {
			byte[] rcfg_magic = provider.readBytes(11, 5);
			hasRcfgMagic = Arrays.equals(rcfg_magic, ASMediaUtils.toBytes("_RCFG"));
		}

		ASMediaFirmwareType firmwareType = OptionUtils.getOption(FIRMWARE_TYPE_OPTION_NAME, settings.options(), FIRMWARE_TYPE_OPTION_DEFAULT);
		switch (firmwareType) {
			case ASMediaFirmwareType.AUTO, ASMediaFirmwareType.IMAGE -> {
				if (hasPromontoryMagic) {
					// Promontory image
					log.appendMsg("Detected firmware type: Promontory");
					loadPromontoryImage(provider, program, monitor, log);
				} else if (hasRcfgMagic) {
					// Regular flash image
					log.appendMsg("Detected firmware type: Flash Image");
					loadFlashImage(provider, program, monitor, log);
				} else if (isAsm246xBridgeImage(provider)) {
					// USB-to-NVMe bridge image
					log.appendMsg("Detected firmware type: ASM246x Bridge Image");
					loadAsm246xBridgeImage(provider, program, monitor, log);
				} else {
					// Raw binary
					if (firmwareType == ASMediaFirmwareType.IMAGE) {
						throw new IOException("Binary is not a valid firmware image.");
					}
					log.appendMsg("Detected firmware type: Raw Binary");
					loadRawBinary(provider, program, monitor, log);
				}
			}
			case ASMediaFirmwareType.BRIDGE_IMAGE -> loadAsm246xBridgeImage(provider, program, monitor, log);
			case ASMediaFirmwareType.RAW -> loadRawBinary(provider, program, monitor, log);
		}
	}

	@Override
	public List<Option> getDefaultOptions(ByteProvider provider, LoadSpec loadSpec,
			DomainObject domainObject, boolean loadIntoProgram, boolean mirrorFsLayout) {
		List<Option> list =
			super.getDefaultOptions(provider, loadSpec, domainObject, loadIntoProgram, mirrorFsLayout);

		list.add(new ASMediaFirmwareTypeOption(FIRMWARE_TYPE_OPTION_NAME, FIRMWARE_TYPE_OPTION_DEFAULT,
			Loader.COMMAND_LINE_ARG_PREFIX + "-firmwareType"));

		return list;
	}

	@Override
	public String validateOptions(ByteProvider provider, LoadSpec loadSpec, List<Option> options, Program program) {
		if (options != null) {
			for (Option option : options) {
				String name = option.getName();
				if (name.equals(FIRMWARE_TYPE_OPTION_NAME)) {
					if (!ASMediaFirmwareType.class.isAssignableFrom(option.getValueClass())) {
						return "Invalid type for option: " + name + " - " + option.getValueClass();
					}
				}
			}
		}

		return super.validateOptions(provider, loadSpec, options, program);
	}

	@Override
	public boolean shouldApplyProcessorLabelsByDefault() {
		return true;
	}
}
