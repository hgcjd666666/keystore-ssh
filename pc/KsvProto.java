package ksv;

import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * KSV 帧协议 v1 的 PC 侧实现。规范见仓库根 PROTOCOL.md，三端实现必须一致。
 *
 * 帧头 16 字节（大端）：
 *   0..2   "KSV"
 *   3      version = 1
 *   4      opcode
 *   5      status（请求必须 0）
 *   6..7   flags（必须 0）
 *   8..11  request_id
 *   12..15 payload_len（<= 1 MiB）
 * payload 是 TLV 序列：tag(1) | len(2 大端) | value(len)，未知 tag 跳过。
 */
public final class KsvProto {

    public static final int MAGIC0 = 0x4B;
    public static final int MAGIC1 = 0x53;
    public static final int MAGIC2 = 0x56;
    public static final int VERSION = 0x01;
    public static final int HDR_LEN = 16;

    public static final int MAX_PAYLOAD = 1 << 20;
    public static final int MAX_DATA = 32 * 1024;
    public static final int MAX_TLV = 64;

    // ---- opcode
    public static final int OP_HELLO = 0x01;
    public static final int OP_SIGN = 0x02;
    public static final int OP_CERT = 0x03;
    public static final int OP_PING = 0x04;
    public static final int OP_LIST_APK = 0x05;
    public static final int OP_BYE = 0x10;
    public static final int OP_SIGN_OK = 0x80;
    public static final int OP_CERT_OK = 0x81;
    public static final int OP_PING_OK = 0x82;
    public static final int OP_HELLO_OK = 0x83;
    public static final int OP_LIST_APK_OK = 0x85;
    public static final int OP_ERR = 0xFF;

    // ---- status
    public static final int OK = 0x00;
    public static final int EBADREQ = 0x01;
    public static final int EOPNOTSUPP = 0x02;
    public static final int ENOKEY = 0x03;
    public static final int EALG = 0x04;
    public static final int EDENIED = 0x05;
    public static final int ETIMEOUT = 0x06;
    public static final int EINTERNAL = 0x07;
    public static final int ETOOBIG = 0x08;
    public static final int EPEER = 0x09;
    public static final int EVERSION = 0x0A;
    /** 请求未通过校验（如 SSH 服务器身份对不上），拒绝执行但不是内部错误 */
    public static final int EVERIFY = 0x0B;

    // ---- tag
    public static final int TAG_ALG = 0x01;
    public static final int TAG_KEY = 0x02;
    public static final int TAG_DATA = 0x03;
    public static final int TAG_SIG = 0x04;
    public static final int TAG_SCOPE = 0x05;
    public static final int TAG_PEER = 0x06;
    public static final int TAG_HOSTKEY = 0x07;
    public static final int TAG_SESSION_ID = 0x08;
    public static final int TAG_BIND_SIG = 0x09;
    public static final int TAG_TARGET = 0x0A;
    public static final int TAG_CERT = 0x0B;
    public static final int TAG_MSG = 0x0C;
    public static final int TAG_CLIENT = 0x0D;
    public static final int TAG_REASON = 0x0E;
    public static final int TAG_PUBBLOB = 0x10;
    /** 一个 APK 证书条目；值是嵌套的 TLV（KEY=id、LABEL、ALG、CERT×N） */
    public static final int TAG_APK_ENTRY = 0x11;
    public static final int TAG_LABEL = 0x12;

    // ---- SCOPE 位图
    public static final int SCOPE_SSH = 0x01;
    public static final int SCOPE_APK = 0x02;

    private KsvProto() {}

    // ------------------------------------------------------------ 帧

    public static final class Frame {
        public final int opcode;
        public final int status;
        public final int requestId;
        private final Map<Integer, List<byte[]>> fields;

        Frame(int opcode, int status, int requestId, Map<Integer, List<byte[]>> fields) {
            this.opcode = opcode;
            this.status = status;
            this.requestId = requestId;
            this.fields = fields;
        }

        public List<byte[]> all(int tag) {
            List<byte[]> v = fields.get(tag);
            return v == null ? new ArrayList<>() : v;
        }

        public byte[] bytes(int tag) {
            List<byte[]> v = fields.get(tag);
            return v == null || v.isEmpty() ? null : v.get(0);
        }

        public String str(int tag) {
            byte[] b = bytes(tag);
            return b == null ? null : new String(b, StandardCharsets.UTF_8);
        }

        public int u8(int tag) {
            byte[] b = bytes(tag);
            return b == null || b.length == 0 ? 0 : b[0] & 0xFF;
        }

        /** 给人看的描述：状态名 + 对端 MSG */
        public String describe() {
            String msg = str(TAG_MSG);
            return statusName(status) + (msg == null || msg.isEmpty() ? "" : "：" + msg);
        }
    }

    // ------------------------------------------------------------ TLV 构造

    public static final class Tlv {
        private final ByteArrayOutputStream out = new ByteArrayOutputStream();

        public Tlv put(int tag, byte[] v) {
            out.write(tag & 0xFF);
            out.write((v.length >>> 8) & 0xFF);
            out.write(v.length & 0xFF);
            out.write(v, 0, v.length);
            return this;
        }

        public Tlv putStr(int tag, String s) {
            return put(tag, s.getBytes(StandardCharsets.UTF_8));
        }

        public Tlv putU8(int tag, int v) {
            return put(tag, new byte[]{(byte) (v & 0xFF)});
        }

        public byte[] build() {
            return out.toByteArray();
        }
    }

    // ------------------------------------------------------------ 编解码

    public static byte[] encode(int opcode, int status, int requestId, byte[] tlv) {
        byte[] out = new byte[HDR_LEN + tlv.length];
        out[0] = (byte) MAGIC0;
        out[1] = (byte) MAGIC1;
        out[2] = (byte) MAGIC2;
        out[3] = (byte) VERSION;
        out[4] = (byte) opcode;
        out[5] = (byte) status;
        out[6] = 0;
        out[7] = 0;
        putBe32(out, 8, requestId);
        putBe32(out, 12, tlv.length);
        System.arraycopy(tlv, 0, out, HDR_LEN, tlv.length);
        return out;
    }

    public static Frame decode(byte[] b) {
        if (b.length < HDR_LEN) throw new IllegalArgumentException("帧太短: " + b.length);
        if ((b[0] & 0xFF) != MAGIC0 || (b[1] & 0xFF) != MAGIC1 || (b[2] & 0xFF) != MAGIC2) {
            throw new IllegalArgumentException("魔数不对");
        }
        if ((b[3] & 0xFF) != VERSION) throw new IllegalArgumentException("版本不支持: " + (b[3] & 0xFF));
        if (be16(b, 6) != 0) throw new IllegalArgumentException("flags 必须为 0");
        int opcode = b[4] & 0xFF;
        int status = b[5] & 0xFF;
        int rid = be32(b, 8);
        int len = be32(b, 12);
        if (len < 0 || len > MAX_PAYLOAD || HDR_LEN + len > b.length) {
            throw new IllegalArgumentException("payload 长度非法: " + len);
        }
        return new Frame(opcode, status, rid, parseTlv(b, HDR_LEN, len));
    }

    public static void write(OutputStream out, int opcode, int status, int requestId, byte[] tlv)
            throws IOException {
        out.write(encode(opcode, status, requestId, tlv));
        out.flush();
    }

    public static Frame read(InputStream in) throws IOException {
        byte[] hdr = readN(in, HDR_LEN);
        if ((hdr[0] & 0xFF) != MAGIC0 || (hdr[1] & 0xFF) != MAGIC1 || (hdr[2] & 0xFF) != MAGIC2) {
            throw new IOException("不是 KSV 帧（魔数不对），对端可能不是 ksv-agent");
        }
        if ((hdr[3] & 0xFF) != VERSION) {
            throw new IOException("协议版本不支持: " + (hdr[3] & 0xFF));
        }
        if (be16(hdr, 6) != 0) throw new IOException("flags 必须为 0");
        int opcode = hdr[4] & 0xFF;
        int status = hdr[5] & 0xFF;
        int rid = be32(hdr, 8);
        int len = be32(hdr, 12);
        if (len < 0 || len > MAX_PAYLOAD) throw new IOException("payload 长度非法: " + len);
        byte[] body = len == 0 ? new byte[0] : readN(in, len);
        return new Frame(opcode, status, rid, parseTlv(body, 0, len));
    }

    // ------------------------------------------------------------ 工具

    public static String statusName(int s) {
        switch (s) {
            case OK: return "OK";
            case EBADREQ: return "EBADREQ";
            case EOPNOTSUPP: return "EOPNOTSUPP";
            case ENOKEY: return "ENOKEY";
            case EALG: return "EALG";
            case EDENIED: return "EDENIED";
            case ETIMEOUT: return "ETIMEOUT";
            case EINTERNAL: return "EINTERNAL";
            case ETOOBIG: return "ETOOBIG";
            case EPEER: return "EPEER";
            case EVERSION: return "EVERSION";
            case EVERIFY: return "EVERIFY";
            default: return "E?" + s;
        }
    }

    public static String opcodeName(int o) {
        switch (o) {
            case OP_HELLO: return "HELLO";
            case OP_SIGN: return "SIGN";
            case OP_CERT: return "CERT";
            case OP_PING: return "PING";
            case OP_LIST_APK: return "LIST_APK";
            case OP_BYE: return "BYE";
            case OP_SIGN_OK: return "SIGN_OK";
            case OP_CERT_OK: return "CERT_OK";
            case OP_PING_OK: return "PING_OK";
            case OP_HELLO_OK: return "HELLO_OK";
            case OP_LIST_APK_OK: return "LIST_APK_OK";
            case OP_ERR: return "ERR";
            default: return "OP?" + o;
        }
    }

    /** 解析一段 TLV 载荷（用于 APK_ENTRY 这类嵌套 TLV），返回按 tag 分组的字段。 */
    public static Map<Integer, List<byte[]>> parseFields(byte[] payload) {
        return parseTlv(payload, 0, payload.length);
    }

    private static byte[] readN(InputStream in, int n) throws IOException {
        byte[] b = new byte[n];
        int got = 0;
        while (got < n) {
            int r = in.read(b, got, n - got);
            if (r < 0) throw new EOFException("连接在对端发完一帧前关闭（已读 " + got + "/" + n + "）");
            got += r;
        }
        return b;
    }

    private static Map<Integer, List<byte[]>> parseTlv(byte[] b, int off, int len) {
        Map<Integer, List<byte[]>> map = new HashMap<>();
        int pos = off;
        int end = off + len;
        int count = 0;
        while (pos < end) {
            if (pos + 3 > end) throw new IllegalArgumentException("TLV 头越界");
            int tag = b[pos] & 0xFF;
            int vlen = ((b[pos + 1] & 0xFF) << 8) | (b[pos + 2] & 0xFF);
            pos += 3;
            if (pos + vlen > end) throw new IllegalArgumentException("TLV 值越界");
            if (++count > MAX_TLV) throw new IllegalArgumentException("TLV 过多");
            byte[] v = new byte[vlen];
            System.arraycopy(b, pos, v, 0, vlen);
            map.computeIfAbsent(tag, k -> new ArrayList<>()).add(v);
            pos += vlen;
        }
        if (pos != end) throw new IllegalArgumentException("TLV 尾部多余字节");
        return map;
    }

    private static int be16(byte[] b, int o) {
        return ((b[o] & 0xFF) << 8) | (b[o + 1] & 0xFF);
    }

    private static int be32(byte[] b, int o) {
        return ((b[o] & 0xFF) << 24) | ((b[o + 1] & 0xFF) << 16)
                | ((b[o + 2] & 0xFF) << 8) | (b[o + 3] & 0xFF);
    }

    private static void putBe32(byte[] b, int o, int v) {
        b[o] = (byte) (v >>> 24);
        b[o + 1] = (byte) (v >>> 16);
        b[o + 2] = (byte) (v >>> 8);
        b[o + 3] = (byte) v;
    }
}
