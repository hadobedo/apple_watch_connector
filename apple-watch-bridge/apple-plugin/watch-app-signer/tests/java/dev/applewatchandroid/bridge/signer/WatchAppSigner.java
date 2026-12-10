/* SPDX-License-Identifier: LGPL-2.1-or-later */
package dev.applewatchandroid.bridge.signer;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

/** Host-JVM synthetic fixture test only. Not integrated into the Android application. */
public final class WatchAppSigner {
    private static native int signBundle(String appPath, byte[] privateKeyPkcs8Der,
                                         byte[] certificateDer, byte[] provisioningProfileCms);
    public static void main(String[] args) throws Exception {
        System.load(Path.of(args[0]).toAbsolutePath().toString());
        byte[] key=Files.readAllBytes(Path.of(args[2]));
        byte[] certificate=Files.readAllBytes(Path.of(args[3]));
        byte[] profile=Files.readAllBytes(Path.of(args[4]));
        try {
            int status=signBundle(args[1],key,certificate,profile);
            if(status!=0)throw new AssertionError("Synthetic JNI signing failed: "+status);
            System.out.println("JNI_SIGNATURE_WRITTEN_NOT_APPLE_AUTHORIZED");
        } finally {Arrays.fill(key,(byte)0);Arrays.fill(certificate,(byte)0);Arrays.fill(profile,(byte)0);}
    }
}
