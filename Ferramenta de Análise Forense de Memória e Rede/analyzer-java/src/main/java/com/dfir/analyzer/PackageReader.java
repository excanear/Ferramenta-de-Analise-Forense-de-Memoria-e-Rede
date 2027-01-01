package com.dfir.analyzer;

import java.io.File;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.HexFormat;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;

/** Lê pacotes .fpkg das versões 1 e 2 (formato descrito em PackageFormat.cs). */
public class PackageReader {
    public enum Protection { NONE, ENCRYPTED, HMAC }
    public enum Signature { ABSENT, VALID, INVALID }

    /** Problema no pacote ou na senha, com mensagem pronta para o usuário. */
    public static class PackageException extends Exception {
        PackageException(String message) { super(message); }
    }

    public static class Result {
        public final byte[] data;
        public final int version;
        public final Protection protection;
        public final Signature signature;
        public final String signer;      // Titular do certificado, se a assinatura é válida
        public final String fingerprint; // SHA-256 do certificado

        Result(byte[] data, int version, Protection protection, Signature signature, String signer, String fingerprint) {
            this.data = data;
            this.version = version;
            this.protection = protection;
            this.signature = signature;
            this.signer = signer;
            this.fingerprint = fingerprint;
        }
    }

    private static final int ITERATIONS = 100_000;

    public static Result read(File file, String password) throws Exception {
        return read(Files.readAllBytes(file.toPath()), password);
    }

    static Result read(byte[] file, String password) throws Exception {
        if (file.length < 5 || !new String(file, 0, 4, StandardCharsets.US_ASCII).equals("FPKG"))
            throw new PackageException("O arquivo não é um pacote .fpkg.");
        int version = file[4];
        if (version != 1 && version != 2)
            throw new PackageException("Versão de pacote não suportada: " + version);

        int saltStart = version == 1 ? 5 : 6;
        int headerSize = saltStart + 32;
        if (file.length < headerSize) throw new PackageException("Pacote incompleto.");
        byte[] salt = Arrays.copyOfRange(file, saltStart, saltStart + 16);
        byte[] nonce = Arrays.copyOfRange(file, saltStart + 16, saltStart + 28);
        int length = littleEndian(file, saltStart + 28);
        if (length < 0 || length > file.length - headerSize) throw new PackageException("Pacote incompleto.");
        int end = headerSize + length;
        byte[] header = Arrays.copyOf(file, headerSize);
        byte[] content = Arrays.copyOfRange(file, headerSize, end);

        Protection protection;
        byte[] data;
        if (version == 1) {
            boolean open = allZero(salt) && allZero(nonce);
            byte[] withoutHmac = open ? removeHmacV1(content, password) : null;
            protection = !open ? Protection.ENCRYPTED : withoutHmac != null ? Protection.HMAC : Protection.NONE;
            data = !open ? decrypt(content, password, salt, nonce, null) : withoutHmac != null ? withoutHmac : content;
        } else {
            switch (file[5]) {
                case 0: protection = Protection.NONE; data = content; break;
                case 1: protection = Protection.ENCRYPTED; data = decrypt(content, password, salt, nonce, header); break;
                case 2: protection = Protection.HMAC; data = removeHmac(header, content, password, salt); break;
                default: throw new PackageException("Tipo de proteção desconhecido: " + file[5]);
            }
        }

        if (end == file.length) return new Result(data, version, protection, Signature.ABSENT, null, null);
        X509Certificate signer = verifySignature(Arrays.copyOf(file, end), Arrays.copyOfRange(file, end, file.length));
        if (signer == null) return new Result(data, version, protection, Signature.INVALID, null, null);
        String fingerprint = HexFormat.of().withUpperCase()
                .formatHex(MessageDigest.getInstance("SHA-256").digest(signer.getEncoded()));
        return new Result(data, version, protection, Signature.VALID, signer.getSubjectX500Principal().getName(), fingerprint);
    }

    private static byte[] decrypt(byte[] content, String password, byte[] salt, byte[] nonce, byte[] header) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(deriveKey(password, salt), "AES"), new GCMParameterSpec(128, nonce));
        if (header != null) cipher.updateAAD(header);
        try {
            return cipher.doFinal(content);
        } catch (AEADBadTagException e) {
            throw new PackageException("Senha incorreta ou pacote adulterado.");
        }
    }

    private static byte[] removeHmac(byte[] header, byte[] content, String password, byte[] salt) throws Exception {
        if (content.length < 32) throw new PackageException("Pacote incompleto.");
        byte[] data = Arrays.copyOf(content, content.length - 32);
        byte[] tag = Arrays.copyOfRange(content, content.length - 32, content.length);
        if (!MessageDigest.isEqual(tag, hmac(deriveKey(password, salt), header, data)))
            throw new PackageException("HMAC inválido: senha incorreta ou pacote adulterado.");
        return data;
    }

    /** A versão 1 não diz se há HMAC. O JSON termina em '}'; se sobram 32 bytes depois dele, são o HMAC. */
    private static byte[] removeHmacV1(byte[] content, String password) throws Exception {
        if (content.length > 32) {
            byte[] data = Arrays.copyOf(content, content.length - 32);
            byte[] tag = Arrays.copyOfRange(content, content.length - 32, content.length);
            byte[] key = MessageDigest.getInstance("SHA-256").digest(password.getBytes(StandardCharsets.UTF_8));
            if (MessageDigest.isEqual(tag, hmac(key, data))) return data;
        }
        if (content.length > 0 && content[content.length - 1] == '}') return null;
        throw new PackageException("HMAC inválido: senha incorreta ou pacote adulterado.");
    }

    /** Devolve o certificado de quem assinou, ou null se a assinatura não corresponde ao pacote. */
    private static X509Certificate verifySignature(byte[] signed, byte[] block) {
        try {
            if (block.length < 5 || littleEndian(block, 0) != block.length - 4) return null;
            CMSSignedData cms = new CMSSignedData(new CMSProcessableByteArray(signed), Arrays.copyOfRange(block, 4, block.length));
            for (SignerInformation signer : cms.getSignerInfos().getSigners()) {
                @SuppressWarnings("unchecked")
                var certificates = cms.getCertificates().getMatches(signer.getSID());
                for (Object holder : certificates) {
                    X509Certificate certificate = new JcaX509CertificateConverter().getCertificate((X509CertificateHolder) holder);
                    if (signer.verify(new JcaSimpleSignerInfoVerifierBuilder().build(certificate))) return certificate;
                }
            }
            return null;
        } catch (Exception e) {
            return null; // Assinatura ilegível ou que não confere
        }
    }

    static byte[] deriveKey(String password, byte[] salt) throws GeneralSecurityException {
        if (password.isEmpty()) password = "\0"; // O Java recusa senha vazia; o pacote nunca usa uma
        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, ITERATIONS, 256);
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
    }

    static byte[] hmac(byte[] key, byte[]... parts) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        for (byte[] part : parts) mac.update(part);
        return mac.doFinal();
    }

    private static int littleEndian(byte[] bytes, int offset) {
        return ByteBuffer.wrap(bytes, offset, 4).order(ByteOrder.LITTLE_ENDIAN).getInt();
    }

    private static boolean allZero(byte[] bytes) {
        for (byte b : bytes) if (b != 0) return false;
        return true;
    }
}
