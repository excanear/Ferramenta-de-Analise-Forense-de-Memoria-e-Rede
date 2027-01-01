package com.dfir.analyzer;

import static org.junit.jupiter.api.Assertions.*;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.stream.IntStream;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.Test;

/** Os pacotes reais do coletor, com e sem assinatura, são testados em scripts/test-e2e.ps1. */
public class PackageReaderTest {
    private static final byte[] JSON = "{\"a\":1}".getBytes(StandardCharsets.UTF_8);
    private static final byte[] SALT = new byte[16], NONCE = new byte[12];
    static { SALT[0] = 1; NONCE[0] = 2; }

    private static byte[] header(int version, int protection, boolean randomized, int length) {
        ByteBuffer b = ByteBuffer.allocate(version == 1 ? 37 : 38).order(ByteOrder.LITTLE_ENDIAN);
        b.put("FPKG".getBytes()).put((byte) version);
        if (version == 2) b.put((byte) protection);
        b.put(randomized ? SALT : new byte[16]).put(randomized ? NONCE : new byte[12]).putInt(length);
        return b.array();
    }

    private static byte[] join(byte[]... parts) {
        int size = 0;
        for (byte[] p : parts) size += p.length;
        ByteBuffer b = ByteBuffer.allocate(size);
        for (byte[] p : parts) b.put(p);
        return b.array();
    }

    private static byte[] encrypted(int version) throws Exception {
        byte[] header = header(version, 1, true, JSON.length + 16);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(PackageReader.deriveKey("senha", SALT), "AES"), new GCMParameterSpec(128, NONCE));
        if (version == 2) c.updateAAD(header);
        return join(header, c.doFinal(JSON));
    }

    private static byte[] hmac(int version) throws Exception {
        byte[] header = header(version, 2, version == 2, JSON.length + 32);
        byte[] tag = version == 2 ? PackageReader.hmac(PackageReader.deriveKey("senha", SALT), header, JSON)
                : PackageReader.hmac(MessageDigest.getInstance("SHA-256").digest("senha".getBytes()), JSON);
        return join(header, JSON, tag);
    }

    private static void rejects(byte[] file, String password) {
        assertThrows(PackageReader.PackageException.class, () -> PackageReader.read(file, password));
    }

    /** Em paralelo, porque cada tentativa deriva a chave de novo. */
    private static void rejectsEachChange(byte[] file, int from, int to) {
        IntStream.range(from, to).parallel().forEach(i -> {
            byte[] changed = file.clone();
            changed[i] ^= 1;
            rejects(changed, "senha");
        });
    }

    @Test
    void readsBothVersions() throws Exception {
        for (int version : new int[]{1, 2}) {
            PackageReader.Result aes = PackageReader.read(encrypted(version), "senha");
            assertArrayEquals(JSON, aes.data);
            assertEquals(PackageReader.Protection.ENCRYPTED, aes.protection);
            PackageReader.Result mac = PackageReader.read(hmac(version), "senha");
            assertArrayEquals(JSON, mac.data);
            assertEquals(PackageReader.Protection.HMAC, mac.protection);
            PackageReader.Result open = PackageReader.read(join(header(version, 0, false, JSON.length), JSON), "");
            assertArrayEquals(JSON, open.data);
            assertEquals(PackageReader.Protection.NONE, open.protection);
            assertEquals(PackageReader.Signature.ABSENT, open.signature);
        }
    }

    @Test
    void rejectsWrongPasswordAndAnyChangedByte() throws Exception {
        for (byte[] file : new byte[][]{encrypted(2), hmac(2), encrypted(1), hmac(1)}) {
            rejects(file, "outra");
            rejects(file, "");
            int header = file[4] == 1 ? 37 : 38;
            rejectsEachChange(file, header, file.length);
        }
    }

    @Test
    void headerIsAuthenticated() throws Exception {
        byte[] file = hmac(2);
        rejectsEachChange(file, 6, 34); // Salt e nonce
    }

    @Test
    void rejectsTruncatedFiles() throws Exception {
        byte[] file = encrypted(2);
        for (int size = 0; size < file.length; size++) rejects(java.util.Arrays.copyOf(file, size), "senha");
    }

    @Test
    void extraBytesAreAnInvalidSignature() throws Exception {
        assertEquals(PackageReader.Signature.INVALID, PackageReader.read(join(encrypted(2), new byte[]{1, 0, 0, 0, 9}), "senha").signature);
    }
}
