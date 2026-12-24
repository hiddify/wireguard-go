package device

// hMostlyEmpty says whether the packets of one read are to be copied out of its buffer: when they take at most
// half of its memory in buffers of their own. The buffer of a read has 128 KB on Linux and stays until the last
// of its packets is delivered, so on a line that brings one packet at a time, a few hundred that waited held
// tens of megabytes.
func hMostlyEmpty(packets int, slab []byte) bool {
	return packets*smallPacketBufSize <= len(slab)/2
}
