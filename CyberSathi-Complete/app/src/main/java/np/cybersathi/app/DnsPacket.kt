package np.cybersathi.app

import java.nio.ByteBuffer

// Only ordinary IPv4 UDP questions addressed to our virtual resolver reach this parser.
class DnsPacket private constructor(val domain: String, val query: ByteArray,
                                    private val source: Int, private val port: Short) {
    companion object {
        const val RESOLVER = 0x0a47ff02 // 10.71.255.2
        fun parse(packet: ByteArray, length: Int): DnsPacket? {
            if (length !in 45..packet.size || packet[0].toInt() != 0x45 || packet[9].toInt() != 17) return null
            val header = ByteBuffer.wrap(packet)
            if (header.getInt(16) != RESOLVER || header.getShort(22).toInt() != 53 ||
                header.getShort(6).toInt() and 0x3fff != 0 ||
                (header.getShort(24).toInt() and 65535) != length-20 ||
                header.getShort(32).toInt() != 1 || packet[30].toInt() and 0x80 != 0) return null
            var offset = 40
            val labels = mutableListOf<String>()
            while (offset < length && packet[offset].toInt() != 0) {
                val size = packet[offset++].toInt()
                if (size !in 1..63 || offset+size >= length) return null
                labels.add(String(packet,offset,size,Charsets.US_ASCII))
                offset += size
            }
            if (offset+5 > length || offset > 295) return null
            return DnsPacket(labels.joinToString("."),packet.copyOfRange(28,length),
                header.getInt(12),header.getShort(20))
        }
    }

    fun response(answer: ByteArray?): ByteArray {
        val dns = if (answer != null && answer.size in 12..32400) answer.clone()
        else query.clone().apply { this[2] = 0x81.toByte(); this[3] = 0x82.toByte() }
        dns[0] = query[0]
        dns[1] = query[1]
        val output = ByteBuffer.allocate(28+dns.size)
        output.putShort(0x4500).putShort(output.capacity().toShort()).putInt(0)
        output.putShort(0x4011).putShort(0).putInt(RESOLVER).putInt(source)
        var sum = 0
        for (i in 0 until 20 step 2) sum += output.getShort(i).toInt() and 0xffff
        while (sum > 65535) sum = (sum and 65535)+(sum ushr 16)
        output.putShort(10,sum.inv().toShort())
        // UDP checksum is optional for IPv4.
        output.putShort(53).putShort(port).putShort((8+dns.size).toShort()).putShort(0).put(dns)
        return output.array()
    }
}
