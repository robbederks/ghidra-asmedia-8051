package asmedia8051;

final class ASMedia8051InstructionInfo {

	private static final int DPL = 0x82;
	private static final int DPH = 0x83;
	private static final int DPX = 0x93;

	private ASMedia8051InstructionInfo() {
	}

	static int unsignedByte(byte[] bytes, int offset) {
		return bytes[offset] & 0xff;
	}

	static int length(int opcode) {
		opcode &= 0xff;

		if ((opcode & 0x0f) == 0x01) {
			return 2;
		}

		return switch (opcode) {
			case 0x02, 0x10, 0x12, 0x20, 0x30, 0x43, 0x53, 0x63, 0x75, 0x85, 0x90,
				 0xb4, 0xb5, 0xb6, 0xb7, 0xd5 -> 3;
			case 0x05, 0x15, 0x24, 0x25, 0x34, 0x35, 0x40, 0x42, 0x44, 0x45, 0x50,
				 0x52, 0x54, 0x55, 0x60, 0x62, 0x64, 0x65, 0x70, 0x72, 0x74,
				 0x76, 0x77, 0x80, 0x82, 0x86, 0x87, 0x92, 0x94, 0x95, 0xa0,
				 0xa2, 0xa6, 0xa7, 0xb0, 0xb2, 0xc0, 0xc2, 0xc5, 0xd0, 0xd2,
				 0xe5, 0xf5 -> 2;
			default -> {
				if ((opcode >= 0x78 && opcode <= 0x7f) ||
						(opcode >= 0x88 && opcode <= 0x8f) ||
						(opcode >= 0xa8 && opcode <= 0xaf) ||
						(opcode >= 0xb8 && opcode <= 0xbf) ||
						(opcode >= 0xd8 && opcode <= 0xdf)) {
					yield opcode >= 0xb8 && opcode <= 0xbf ? 3 : 2;
				}
				yield 1;
			}
		};
	}

	static boolean isControlFlowBoundary(int opcode) {
		opcode &= 0xff;
		return (opcode & 0x0f) == 0x01 ||
			opcode == 0x02 || opcode == 0x10 || opcode == 0x12 || opcode == 0x20 ||
			opcode == 0x22 || opcode == 0x30 || opcode == 0x32 || opcode == 0x40 ||
			opcode == 0x50 || opcode == 0x60 || opcode == 0x70 || opcode == 0x73 ||
			opcode == 0x80 || opcode == 0xd5 ||
			(opcode >= 0xb4 && opcode <= 0xbf) ||
			(opcode >= 0xd8 && opcode <= 0xdf);
	}

	static boolean clobbersDptrOrDpx(byte[] bytes, int offset, int blockLength) {
		int opcode = unsignedByte(bytes, offset);
		int length = length(opcode);
		if (offset + length > blockLength) {
			return true;
		}

		return switch (opcode) {
			case 0x05, 0x15, 0x42, 0x43, 0x52, 0x53, 0x62, 0x63, 0x75, 0x86, 0x87,
				 0xc5, 0xd0, 0xf5 -> isTrackedDptrDirect(unsignedByte(bytes, offset + 1));
			case 0x85 -> isTrackedDptrDirect(unsignedByte(bytes, offset + 2));
			default -> {
				if (opcode >= 0x88 && opcode <= 0x8f) {
					yield isTrackedDptrDirect(unsignedByte(bytes, offset + 1));
				}
				yield false;
			}
		};
	}

	private static boolean isTrackedDptrDirect(int direct) {
		return direct == DPL || direct == DPH || direct == DPX;
	}
}
