package ksv;

import com.android.apksig.ApkSigner;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.LinkOption;
import java.nio.file.StandardCopyOption;
import java.nio.file.Paths;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.AlgorithmParameters;
import java.security.spec.AlgorithmParameterSpec;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Security;
import java.security.Signature;
import java.security.SignatureException;
import java.security.SignatureSpi;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.RSAPrivateKey;
import java.security.spec.ECParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * 用官方 apksig 库给 APK 做 v2 签名，私钥操作可以转发到手机。
 *
 * 本地模式:
 *   java -cp out:apksigner.jar ksv.KsvApkSigner --in a.apk --out b.apk \
 *        --cert cert.pem --key key.pk8.pem
 *
 * 远程模式（私钥在手机 Keystore，PC 只发待签数据）:
 *   java -cp out:apksigner.jar ksv.KsvApkSigner --in a.apk --out b.apk \
 *        --agent 192.168.2.2:7022 --agent-key mykey [--cert cert.pem]
 *
 * 列出手机上的 APK 证书条目（公开信息，不弹指纹）:
 *   java -cp out:apksigner.jar ksv.KsvApkSigner --list-apk --agent 192.168.2.2:7022
 *
 *   不给 --cert 时先向手机要证书链（KSV 协议的 CERT 请求），证书是公开信息，
 *   这一步不碰私钥、不弹指纹；随后签名才需要指纹。
 *
 * 远程模式给 JCA 注册一个最高优先级 Provider，把 SHA256withRSA /
 * SHA256withECDSA 的 sign() 换成一次 KSV 帧往返；apksig 照常算 digest、拼块。
 * 协议细节见仓库根 PROTOCOL.md。
 */
public final class KsvApkSigner {

    private static String gHost;
    private static int gPort;
    private static String gKeyRef;
    /** 用于验签自检的证书公钥：本地/远程都要证明"私钥确实属于这张证书" */
    private static PublicKey gVerifyKey;

    public static void main(String[] args) throws Exception {
        String in = null, out = null, certPath = null, keyPath = null, agent = null, keyRef = null;
        int minSdk = 24;
        boolean listApk = false;
        for (int i = 0; i < args.length; i++) {
            String a = args[i];
            if (a.equals("--help") || a.equals("-h")) {
                System.err.println("用法: --in <apk> --out <apk> [--cert <pem>] "
                        + "(--key <pk8> | --agent host:port [--agent-key ref]) [--min-sdk N]\n"
                        + "      --list-apk --agent host:port");
                System.exit(0);
            }
            if (a.equals("--list-apk")) {
                listApk = true;
                continue;
            }
            String v = (i + 1 < args.length) ? args[++i] : null;
            if (v == null) {
                System.err.println("参数 " + a + " 缺少值");
                System.exit(2);
            }
            if (a.equals("--in")) in = v;
            else if (a.equals("--out")) out = v;
            else if (a.equals("--cert")) certPath = v;
            else if (a.equals("--key")) keyPath = v;
            else if (a.equals("--agent")) agent = v;
            else if (a.equals("--agent-key")) keyRef = v;
            else if (a.equals("--min-sdk")) {
                try {
                    minSdk = Integer.parseInt(v);
                } catch (NumberFormatException e) {
                    System.err.println("--min-sdk 需要整数: " + v);
                    System.exit(2);
                }
            } else {
                System.err.println("未知参数: " + a);
                System.exit(2);
            }
        }
        if (listApk) {
            if (agent == null) {
                System.err.println("--list-apk 需要 --agent host:port");
                System.exit(2);
            }
            String[] hp = agent.split(":");
            gHost = hp[0];
            gPort = hp.length > 1 ? Integer.parseInt(hp[1]) : 7022;
            listApk(gHost, gPort);
            return;
        }
        if (minSdk < 24) {
            throw new IllegalStateException("minSdk " + minSdk + " < 24：这些设备只认 v1 签名，本工具明确不做 v1");
        }
        if (in == null || out == null) {
            System.err.println("用法: --in <apk> --out <apk> [--cert <pem>] "
                    + "(--key <pk8> | --agent host:port [--agent-key ref])\n"
                    + "      或: --list-apk --agent host:port");
            System.exit(1);
        }
        Path input = Paths.get(in).toAbsolutePath();
        Path output = Paths.get(out).toAbsolutePath();
        rejectSameFile(input, output);
        if (agent == null && certPath == null) {
            throw new IllegalStateException("本地模式必须给 --cert");
        }
        if (agent == null && keyPath == null) {
            throw new IllegalStateException("需要 --key 或 --agent");
        }

        if (agent != null) {
            String[] hp = agent.split(":");
            gHost = hp[0];
            gPort = hp.length > 1 ? Integer.parseInt(hp[1]) : 7022;
            gKeyRef = keyRef != null ? keyRef : "default";
        }

        // 证书来源：--cert 优先；远程模式没给就跟手机要
        List<X509Certificate> certs;
        if (certPath != null) {
            certs = loadCerts(certPath);
            if (certs.isEmpty()) throw new IllegalStateException("证书文件为空");
        } else {
            System.out.println("未给 --cert，从手机取 " + gKeyRef + " 的证书链…");
            certs = fetchCerts(gHost, gPort, gKeyRef);
        }
        gVerifyKey = certs.get(0).getPublicKey();
        PrivateKey key;
        String keyAlg = gVerifyKey.getAlgorithm();

        if (agent != null) {
            Security.insertProviderAt(new RemoteProvider(), 1);
            key = keyAlg.equalsIgnoreCase("EC") ? new RemoteEcKey() : new RemoteRsaKey();
            System.out.println("远程签名: " + gHost + ":" + gPort + " key=" + gKeyRef
                    + " alg=" + keyAlg + " 证书 " + certs.size() + " 张");
        } else if (keyPath != null) {
            key = loadKey(keyPath);
            String jcaAlg = keyAlg.equalsIgnoreCase("EC") ? "SHA256withECDSA" : "SHA256withRSA";
            byte[] probe = new byte[32];
            new java.security.SecureRandom().nextBytes(probe);
            if (!verifySig(gVerifyKey, jcaAlg, probe, signWithKey(key, jcaAlg, probe))) {
                throw new IllegalStateException("私钥与证书不匹配（--cert 与 --key 不是一对）");
            }
            System.out.println("本地私钥: " + keyPath + "（已校验与证书配对）");
        } else {
            throw new IllegalStateException("需要 --key 或 --agent");
        }

        ApkSigner.SignerConfig cfg = new ApkSigner.SignerConfig.Builder("ksv", key, certs).build();
        // Never hand the destination to apksig: it may truncate before signing
        // fails (including a rejected remote authorization).
        Path temporary = createStagingFile(output);
        try {
            ApkSigner signer = new ApkSigner.Builder(Collections.singletonList(cfg))
                    .setInputApk(input.toFile())
                    .setOutputApk(temporary.toFile())
                    .setMinSdkVersion(minSdk)
                    .setV1SigningEnabled(false)
                    .setV2SigningEnabled(true)
                    .setV3SigningEnabled(false)
                    .setV4SigningEnabled(false)
                    .build();
            signer.sign();
            rejectSameFile(input, output);
            // Fail closed if the filesystem cannot atomically replace. A
            // non-atomic fallback could destroy the old output on move failure.
            Files.move(temporary, output, StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING);
        } catch (Exception | Error failure) {
            try {
                Files.deleteIfExists(temporary);
            } catch (Exception cleanupFailure) {
                failure.addSuppressed(cleanupFailure);
            }
            throw failure;
        }
        System.out.println("签名完成: " + out);
    }

    /** 列出手机上的 APK 证书条目：只读公开目录，不经过 App/TEE，不弹指纹。 */
    static void listApk(String host, int port) throws Exception {
        KsvProto.Frame f;
        try (Socket s = connectKsv(host, port, 60000)) {
            KsvProto.write(s.getOutputStream(), KsvProto.OP_LIST_APK, 0, 1, new byte[0]);
            f = KsvProto.read(s.getInputStream());
        }
        if (f.opcode == KsvProto.OP_ERR && f.status == KsvProto.EOPNOTSUPP) {
            throw new IllegalStateException("手机端 ksv-agent 不支持列出 APK 证书（EOPNOTSUPP），请更新手机上的模块");
        }
        if (f.opcode != KsvProto.OP_LIST_APK_OK || f.status != KsvProto.OK) {
            throw new IllegalStateException("列出 APK 证书失败：" + f.describe());
        }
        List<byte[]> entries = f.all(KsvProto.TAG_APK_ENTRY);
        if (entries.isEmpty()) {
            System.out.println("手机上没有 APK 证书条目");
            return;
        }
        System.out.println("id\tlabel\talg\tsubject\tsha256\tcerts");
        for (byte[] entry : entries) {
            Map<Integer, List<byte[]>> m = KsvProto.parseFields(entry);
            String id = fieldStr(m, KsvProto.TAG_KEY);
            String label = fieldStr(m, KsvProto.TAG_LABEL);
            String alg = fieldStr(m, KsvProto.TAG_ALG);
            List<byte[]> certs = m.get(KsvProto.TAG_CERT);
            int count = certs == null ? 0 : certs.size();
            String subject = "-";
            String sha = "-";
            if (certs != null && !certs.isEmpty()) {
                try {
                    X509Certificate cert = (X509Certificate) CertificateFactory.getInstance("X.509")
                            .generateCertificate(new ByteArrayInputStream(certs.get(0)));
                    subject = cert.getSubjectX500Principal().getName();
                    sha = hex(java.security.MessageDigest.getInstance("SHA-256").digest(certs.get(0)));
                } catch (Exception e) {
                    subject = "(证书解析失败: " + e.getMessage() + ")";
                }
            }
            System.out.println((id == null ? "" : id) + "\t" + (label == null ? "" : label)
                    + "\t" + (alg == null ? "" : alg) + "\t" + subject + "\t" + sha + "\t" + count);
        }
    }

    private static String fieldStr(Map<Integer, List<byte[]>> m, int tag) {
        List<byte[]> v = m.get(tag);
        if (v == null || v.isEmpty()) return null;
        return new String(v.get(0), StandardCharsets.UTF_8);
    }

    private static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) sb.append(String.format("%02x", x & 0xff));
        return sb.toString();
    }

    static Path createStagingFile(Path output) throws Exception {
        Set<PosixFilePermission> permissions = PosixFilePermissions.fromString("rw-r--r--");
        if (Files.isRegularFile(output, LinkOption.NOFOLLOW_LINKS)) {
            try {
                permissions = Files.getPosixFilePermissions(output, LinkOption.NOFOLLOW_LINKS);
            } catch (UnsupportedOperationException ignored) {
                // Non-POSIX filesystem: retain the provider's secure defaults.
                return Files.createTempFile(output.getParent(), "ksv-sign-", ".apk");
            }
        }
        try {
            // Set permissions at creation, before signing and atomic replacement.
            // New outputs honor the process umask; replacements keep the old mode.
            return Files.createTempFile(output.getParent(), "ksv-sign-", ".apk",
                    PosixFilePermissions.asFileAttribute(permissions));
        } catch (UnsupportedOperationException ignored) {
            // Windows and other providers without POSIX attributes.
            return Files.createTempFile(output.getParent(), "ksv-sign-", ".apk");
        }
    }

    static void rejectSameFile(Path input, Path output) throws Exception {
        if (input.equals(output) || (Files.exists(output, LinkOption.NOFOLLOW_LINKS)
                && Files.isSameFile(input, output))) {
            throw new IllegalArgumentException("--in 与 --out 不能是同一个文件（包括符号链接和硬链接）");
        }
    }

    // ------------------------------------------------------------ 证书 / 私钥

    static List<X509Certificate> loadCerts(String path) throws Exception {
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        try (InputStream in = Files.newInputStream(Paths.get(path))) {
            Collection<? extends Certificate> raw = cf.generateCertificates(in);
            List<X509Certificate> out = new ArrayList<>();
            for (Certificate c : raw) out.add((X509Certificate) c);
            return out;
        }
    }

    static PrivateKey loadKey(String path) throws Exception {
        byte[] raw = Files.readAllBytes(Paths.get(path));
        String head = new String(raw, 0, Math.min(raw.length, 64), StandardCharsets.US_ASCII);
        byte[] der = head.contains("-----BEGIN")
                ? pemToDer(new String(raw, StandardCharsets.UTF_8))
                : raw;
        for (String alg : new String[]{"RSA", "EC"}) {
            try {
                return KeyFactory.getInstance(alg).generatePrivate(new PKCS8EncodedKeySpec(der));
            } catch (Exception ignored) {
                // 换算法再试
            }
        }
        throw new IllegalStateException("不是 PKCS#8 RSA/EC 私钥: " + path);
    }

    static byte[] pemToDer(String pem) {
        StringBuilder b = new StringBuilder();
        for (String line : pem.split("\n")) {
            String t = line.trim();
            if (t.isEmpty() || t.startsWith("-----")) continue;
            b.append(t);
        }
        return Base64.getDecoder().decode(b.toString());
    }

    // ------------------------------------------------------------ 远程签名 Provider

    static final class RemoteProvider extends Provider {
        RemoteProvider() {
            super("KsvRemote", "1.0", "KeystoreSSH remote signature provider");
            put("Signature.SHA256withRSA", Sha256Rsa.class.getName());
            put("Signature.SHA512withRSA", Sha512Rsa.class.getName());
            put("Signature.SHA256withECDSA", Sha256Ec.class.getName());
            put("Signature.SHA512withECDSA", Sha512Ec.class.getName());
        }
    }

    /** 所有远程签名共用的骨架：数据攒着，sign() 时一次 TCP 往返 */
    public static abstract class RemoteSpi extends SignatureSpi {
        private final ByteArrayOutputStream buf = new ByteArrayOutputStream();

        protected abstract String algName();

        @Override protected void engineInitVerify(PublicKey publicKey) {
            throw new UnsupportedOperationException("远程 Provider 只做签名");
        }

        @Override protected void engineInitSign(PrivateKey privateKey) {
            buf.reset();
        }

        @Override protected void engineUpdate(byte b) { buf.write(b); }

        @Override protected void engineUpdate(byte[] b, int off, int len) { buf.write(b, off, len); }

        @Override protected byte[] engineSign() throws SignatureException {
            try {
                byte[] data = buf.toByteArray();
                byte[] sig = remoteSign(algName(), data);
                // 自检：手机回来的签名必须能被证书公钥验过，否则就是配错证书
                if (gVerifyKey != null && !verifySig(gVerifyKey, algName(), data, sig)) {
                    throw new SignatureException("手机返回的签名与 --cert 证书不匹配");
                }
                return sig;
            } catch (SignatureException e) {
                throw e;
            } catch (Exception e) {
                throw new SignatureException(e.getMessage(), e);
            }
        }

        @Override protected boolean engineVerify(byte[] sigBytes) {
            throw new UnsupportedOperationException("远程 Provider 只做签名");
        }

        @Override protected void engineSetParameter(String param, Object value) {}

        @Override protected Object engineGetParameter(String param) { return null; }

        @Override protected void engineSetParameter(AlgorithmParameterSpec params) {}

        @Override protected AlgorithmParameters engineGetParameters() { return null; }
    }

    public static final class Sha256Rsa extends RemoteSpi {
        protected String algName() { return "SHA256withRSA"; }
    }

    public static final class Sha512Rsa extends RemoteSpi {
        protected String algName() { return "SHA512withRSA"; }
    }

    public static final class Sha256Ec extends RemoteSpi {
        protected String algName() { return "SHA256withECDSA"; }
    }

    public static final class Sha512Ec extends RemoteSpi {
        protected String algName() { return "SHA512withECDSA"; }
    }

    /** 用 JDK 自带的 provider 验签（不能用默认顺序，否则会被远程 Provider 再拦一次） */
    static boolean verifySig(PublicKey pub, String alg, byte[] data, byte[] sig) {
        try {
            Signature v;
            try {
                v = Signature.getInstance(alg, "SunRsaSign");
            } catch (NoSuchAlgorithmException e) {
                v = Signature.getInstance(alg, "SunEC");
            }
            v.initVerify(pub);
            v.update(data);
            return v.verify(sig);
        } catch (Throwable t) {
            return false;
        }
    }

    static byte[] signWithKey(PrivateKey key, String alg, byte[] data) throws Exception {
        Signature s = Signature.getInstance(alg);
        s.initSign(key);
        s.update(data);
        return s.sign();
    }

    /** 走 KSV 帧协议请求签名：一次连接一次往返，见 PROTOCOL.md */
    static byte[] remoteSign(String alg, byte[] data) throws Exception {
        if (data.length > KsvProto.MAX_DATA) {
            throw new IllegalStateException("待签数据 " + data.length + "B 超过协议上限 "
                    + KsvProto.MAX_DATA + "B");
        }
        byte[] tlv = new KsvProto.Tlv()
                .putU8(KsvProto.TAG_SCOPE, KsvProto.SCOPE_APK)
                .putStr(KsvProto.TAG_ALG, alg)
                .putStr(KsvProto.TAG_KEY, gKeyRef)
                .put(KsvProto.TAG_DATA, data)
                .build();
        KsvProto.Frame f;
        try (Socket s = connectKsv(gHost, gPort, 180000)) {
            KsvProto.write(s.getOutputStream(), KsvProto.OP_SIGN, 0, 1, tlv);
            f = KsvProto.read(s.getInputStream());
        }
        if (f.opcode != KsvProto.OP_SIGN_OK || f.status != KsvProto.OK) {
            throw new IllegalStateException(hint(f));
        }
        byte[] sig = f.bytes(KsvProto.TAG_SIG);
        if (sig == null || sig.length == 0) {
            throw new IllegalStateException("手机回了 SIGN_OK 但没有签名");
        }
        return sig;
    }

    /** 向手机要证书链：证书是公开信息，这一步不碰私钥、不弹指纹 */
    static List<X509Certificate> fetchCerts(String host, int port, String keyRef) throws Exception {
        byte[] tlv = new KsvProto.Tlv().putStr(KsvProto.TAG_KEY, keyRef).build();
        KsvProto.Frame f;
        try (Socket s = connectKsv(host, port, 60000)) {
            KsvProto.write(s.getOutputStream(), KsvProto.OP_CERT, 0, 1, tlv);
            f = KsvProto.read(s.getInputStream());
        }
        if (f.opcode != KsvProto.OP_CERT_OK || f.status != KsvProto.OK) {
            throw new IllegalStateException("取证书失败：" + f.describe());
        }
        List<byte[]> ders = f.all(KsvProto.TAG_CERT);
        if (ders.isEmpty()) throw new IllegalStateException("手机返回空证书链");
        CertificateFactory cf = CertificateFactory.getInstance("X.509");
        List<X509Certificate> out = new ArrayList<>();
        for (byte[] der : ders) {
            out.add((X509Certificate) cf.generateCertificate(new ByteArrayInputStream(der)));
        }
        return out;
    }

    static Socket connectKsv(String host, int port, int timeoutMs) throws Exception {
        Socket s = new Socket();
        s.connect(new InetSocketAddress(host, port), 10000);
        s.setSoTimeout(timeoutMs);
        return s;
    }

    /** 把 status 翻译成用户能照着做的话 */
    static String hint(KsvProto.Frame f) {
        String base = "手机拒绝签名：" + f.describe();
        switch (f.status) {
            case KsvProto.EDENIED:
                return base + "\n提示：请在手机弹出的指纹框里验证；被锁屏挡住的话解锁再重试";
            case KsvProto.ENOKEY:
                return base + "\n提示：--agent-key 要与手机上条目的 id 或 label 一致";
            case KsvProto.ETIMEOUT:
                return base + "\n提示：手机没响应，查网络和 App 是否被系统冻结";
            case KsvProto.EALG:
                return base + "\n提示：只支持 RSA 与 EC 证书";
            case KsvProto.EVERIFY:
                return base + "\n提示：服务器身份没通过校验（session-bind 签名或 hostkey 对不上），已拒绝签名";
            default:
                return base;
        }
    }

    // ------------------------------------------------------------ 占位私钥

    public static final class RemoteRsaKey implements RSAPrivateKey {
        public String getAlgorithm() { return "RSA"; }
        public String getFormat() { return null; }
        public byte[] getEncoded() { return null; }
        public BigInteger getModulus() { return BigInteger.ZERO; }
        public BigInteger getPrivateExponent() { return BigInteger.ZERO; }
    }

    public static final class RemoteEcKey implements ECPrivateKey {
        public String getAlgorithm() { return "EC"; }
        public String getFormat() { return null; }
        public byte[] getEncoded() { return null; }
        public BigInteger getS() { return BigInteger.ZERO; }
        public ECParameterSpec getParams() { return null; }
    }
}
