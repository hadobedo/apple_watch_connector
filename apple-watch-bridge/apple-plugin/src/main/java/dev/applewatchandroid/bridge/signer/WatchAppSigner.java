package dev.applewatchandroid.bridge.signer;

/** Separate LGPL signer library; the account worker owns and wipes all input key bytes. */
public final class WatchAppSigner {
    static { System.loadLibrary("awc_watch_app_signer"); }
    private WatchAppSigner() { }
    public static native int signBundle(String appPath, byte[] privateKeyPkcs8Der,
                                       byte[] certificateDer, byte[] provisioningProfileCms);
}
