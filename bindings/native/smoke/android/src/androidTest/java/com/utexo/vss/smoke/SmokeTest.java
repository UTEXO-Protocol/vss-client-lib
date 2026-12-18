package com.utexo.vss.smoke;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;

import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import com.sun.jna.Library;
import com.sun.jna.Memory;
import com.sun.jna.Native;
import com.sun.jna.NativeLong;
import com.sun.jna.Pointer;
import com.sun.jna.Structure;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Random;
import org.junit.Test;
import org.junit.runner.RunWith;

/** A 1 MiB archive backs up to the host server and reads back byte for byte. */
@RunWith(AndroidJUnit4.class)
public class SmokeTest {
    @Structure.FieldOrder({"ptr", "len"})
    public static class Slice extends Structure {
        public Pointer ptr;
        public NativeLong len;

        public static class ByValue extends Slice implements Structure.ByValue {}
    }

    @Structure.FieldOrder({"serverUrl", "storeId", "signingKey", "encryptionKey", "fingerprint", "network", "allowPlainHttp", "post", "postCtx"})
    public static class Config extends Structure {
        public Slice.ByValue serverUrl, storeId, signingKey, encryptionKey, fingerprint, network;
        public byte allowPlainHttp;
        public Pointer post, postCtx;
    }

    public interface Vss extends Library {
        Pointer vss_prepare(Config c, long known, Slice.ByValue attempts, Slice.ByValue path);
        Pointer vss_commit(Pointer prepared);
        Pointer vss_read(Config c, Slice.ByValue outPath);
        int vss_code(Pointer r);
        long vss_version(Pointer r);
        void vss_free(Pointer r);
    }

    private static Slice.ByValue slice(byte[] bytes) {
        Memory memory = new Memory(Math.max(bytes.length, 1));
        memory.write(0, bytes, 0, bytes.length);
        Slice.ByValue s = new Slice.ByValue();
        s.ptr = memory;
        s.len = new NativeLong(bytes.length);
        return s;
    }

    private static Slice.ByValue text(String s) {
        return slice(s.getBytes(StandardCharsets.UTF_8));
    }

    @Test
    public void backsUpAndReadsOneMiB() throws Exception {
        File dir = InstrumentationRegistry.getInstrumentation().getTargetContext().getFilesDir();
        File archive = new File(dir, "archive");
        File out = new File(dir, "out");
        byte[] payload = new byte[1 << 20];
        new Random(1).nextBytes(payload);
        Files.write(archive.toPath(), payload);

        Vss vss = Native.load("vss_client", Vss.class);
        Config c = new Config();
        c.serverUrl = text("http://10.0.2.2:8080/vss");
        c.storeId = text("android");
        byte[] key = new byte[32];
        key[31] = 1;
        c.signingKey = slice(key);
        byte[] enc = new byte[32];
        enc[31] = 2;
        c.encryptionKey = slice(enc);
        c.fingerprint = text("73c5da0a");
        c.network = text("regtest");
        c.allowPlainHttp = 1;

        Pointer prepared = vss.vss_prepare(c, 0, slice(new byte[0]), text(archive.getPath()));
        assertEquals(0, vss.vss_code(prepared));
        Pointer sent = vss.vss_commit(prepared);
        assertEquals(0, vss.vss_code(sent));
        vss.vss_free(sent);
        vss.vss_free(prepared);

        Pointer read = vss.vss_read(c, text(out.getPath()));
        assertEquals(0, vss.vss_code(read));
        assertEquals(1, vss.vss_version(read));
        vss.vss_free(read);
        assertArrayEquals(payload, Files.readAllBytes(out.toPath()));
    }
}
