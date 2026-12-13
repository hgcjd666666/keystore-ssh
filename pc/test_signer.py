"""Test real signer orchestration with local RSA keys and a fake apksig writer.

No phone, network, fingerprint prompt or Android SDK is needed. The fake writes
partial output before simulating rejection, exercising the production transaction.
"""
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = Path(os.environ.get("KSV_TEST_ROOT", ROOT.parents[1] / "review-tests")) / "pc"
MOCK_APKSIG = r"""
package com.android.apksig;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.List;
public final class ApkSigner {
    private final File input, output;
    private ApkSigner(File input, File output) { this.input = input; this.output = output; }
    public void sign() throws Exception {
        Path destination = Path.of(System.getProperty("ksv.test.output"));
        if (!output.toPath().getParent().equals(destination.getParent())
                || !output.getName().startsWith("ksv-sign-")) {
            throw new AssertionError("output is not a sibling staging file");
        }
        Files.write(output.toPath(), "partial signature".getBytes());
        if ("sign".equals(System.getProperty("ksv.test.fail"))) {
            throw new java.security.SignatureException("mock authorization rejected");
        }
        Files.write(output.toPath(), ("signed:" + Files.readString(input.toPath())).getBytes());
    }
    public static final class SignerConfig {
        public static final class Builder {
            public Builder(String name, PrivateKey key, List<X509Certificate> certs) {}
            public SignerConfig build() { return new SignerConfig(); }
        }
    }
    public static final class Builder {
        private File input, output;
        public Builder(List<SignerConfig> configs) {}
        public Builder setInputApk(File file) { input = file; return this; }
        public Builder setOutputApk(File file) { output = file; return this; }
        public Builder setMinSdkVersion(int value) { return this; }
        public Builder setV1SigningEnabled(boolean value) { return this; }
        public Builder setV2SigningEnabled(boolean value) { return this; }
        public Builder setV3SigningEnabled(boolean value) { return this; }
        public Builder setV4SigningEnabled(boolean value) { return this; }
        public ApkSigner build() {
            if ("build".equals(System.getProperty("ksv.test.fail"))) {
                throw new IllegalStateException("mock builder rejected");
            }
            return new ApkSigner(input, output);
        }
    }
}
"""


@unittest.skipUnless(all(shutil.which(tool) for tool in ("javac", "java", "openssl")),
                     "requires local JDK and openssl")
class SignerOutputTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ARTIFACTS.mkdir(parents=True, exist_ok=True)
        cls.workspace = tempfile.TemporaryDirectory(prefix="signer-", dir=ARTIFACTS)
        cls.addClassCleanup(cls.workspace.cleanup)
        cls.base = Path(cls.workspace.name)
        cls.classes = cls.base / "classes"
        cls.classes.mkdir()
        source = cls.base / "ApkSigner.java"
        source.write_text(MOCK_APKSIG)
        subprocess.run(["javac", "-d", str(cls.classes), str(source),
                        str(ROOT / "pc/KsvProto.java"), str(ROOT / "pc/KsvApkSigner.java")],
                       check=True, capture_output=True, text=True, timeout=30)
        cls.key = cls.base / "key.pem"
        cls.cert = cls.base / "cert.pem"
        subprocess.run(["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes", "-x509",
                        "-days", "1", "-subj", "/CN=PC safety test/", "-keyout", str(cls.key),
                        "-out", str(cls.cert)], check=True, capture_output=True, timeout=30)

    def setUp(self):
        self.case = tempfile.TemporaryDirectory(prefix="case-", dir=self.base)
        self.addCleanup(self.case.cleanup)
        self.directory = Path(self.case.name)
        self.input = self.directory / "input.apk"
        self.output = self.directory / "output.apk"
        self.input.write_bytes(b"original apk")

    def sign(self, output=None, failure=None, extra=None, umask=None):
        output = self.output if output is None else output
        properties = ["-Dksv.test.output=" + str(output)]
        if failure:
            properties.append("-Dksv.test.fail=" + failure)
        child_setup = (lambda: os.umask(umask)) if umask is not None else None
        result = subprocess.run(["java", *properties, "-cp", str(self.classes), "ksv.KsvApkSigner",
                                 "--in", str(self.input), "--out", str(output),
                                 *(extra if extra is not None else
                                   ["--key", str(self.key), "--cert", str(self.cert)])],
                                capture_output=True, text=True, timeout=15, preexec_fn=child_setup)
        self.assertEqual(self.input.read_bytes(), b"original apk")
        self.assertEqual(list(self.directory.glob("ksv-sign-*")), [])
        return result

    def test_same_path_rejected_before_key_access(self):
        result = self.sign(output=self.input, extra=["--key", "missing", "--cert", "missing"])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("--in 与 --out", result.stderr)
        self.assertNotIn("本地私钥", result.stdout)

    def test_symlink_and_hardlink_aliases_rejected_before_remote_contact(self):
        for kind in ("symlink", "hardlink"):
            with self.subTest(kind=kind):
                if kind == "symlink":
                    self.output.symlink_to(self.input)
                else:
                    os.link(self.input, self.output)
                result = self.sign(extra=["--agent", "127.0.0.1:1"])
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("--in 与 --out", result.stderr)
                self.assertNotIn("从手机取", result.stdout)
                self.assertEqual(self.output.read_bytes(), b"original apk")
                self.output.unlink()

    def test_success_replaces_old_or_creates_new_output(self):
        for existing in (False, True):
            with self.subTest(existing=existing):
                if existing:
                    self.output.write_bytes(b"old output")
                result = self.sign()
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.output.read_bytes(), b"signed:original apk")
                self.output.unlink()

    def test_output_permissions_are_readable_and_existing_mode_is_preserved(self):
        if os.name != "posix":
            self.skipTest("POSIX permission bits are unavailable")

        created = self.sign(umask=0o022)
        self.assertEqual(created.returncode, 0, created.stderr)
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o644)

        self.output.chmod(0o640)
        replaced = self.sign(umask=0o022)
        self.assertEqual(replaced.returncode, 0, replaced.stderr)
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o640)

    def test_signing_or_builder_failure_preserves_old_output(self):
        for failure in ("sign", "build"):
            with self.subTest(failure=failure):
                self.output.write_bytes(b"old output")
                self.output.chmod(0o600)
                before = self.output.stat().st_ino
                result = self.sign(failure=failure)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("mock", result.stderr)
                self.assertEqual(self.output.read_bytes(), b"old output")
                self.assertEqual(self.output.stat().st_ino, before)
                self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o600)

    def test_rejection_without_old_output_leaves_no_output(self):
        result = self.sign(failure="sign")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("authorization rejected", result.stderr)
        self.assertFalse(self.output.exists())

    def test_failed_replace_preserves_existing_directory(self):
        self.output.mkdir()
        sentinel = self.output / "sentinel"
        sentinel.write_bytes(b"old directory")
        result = self.sign()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(sentinel.read_bytes(), b"old directory")

    def test_destination_symlink_replaced_without_modifying_its_target(self):
        target = self.directory / "unrelated.apk"
        target.write_bytes(b"unrelated old output")
        self.output.symlink_to(target)
        rejected = self.sign(failure="sign")
        self.assertNotEqual(rejected.returncode, 0)
        self.assertTrue(self.output.is_symlink())
        self.assertEqual(target.read_bytes(), b"unrelated old output")
        succeeded = self.sign()
        self.assertEqual(succeeded.returncode, 0, succeeded.stderr)
        self.assertFalse(self.output.is_symlink())
        self.assertEqual(target.read_bytes(), b"unrelated old output")
        self.assertEqual(self.output.read_bytes(), b"signed:original apk")


if __name__ == "__main__":
    unittest.main()
