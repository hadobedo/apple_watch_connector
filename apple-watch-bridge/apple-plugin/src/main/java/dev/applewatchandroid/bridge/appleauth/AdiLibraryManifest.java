package dev.applewatchandroid.bridge.appleauth;

import android.content.Context;
import java.io.*;
import java.security.*;
import java.util.*;
import org.json.*;

/** Pins the Apple CDN libraries to the reviewed ABI/symbol version. No arbitrary library import. */
public final class AdiLibraryManifest {
    private final JSONObject value;
    private AdiLibraryManifest(JSONObject value){this.value=value;}
    public static AdiLibraryManifest load(Context context) throws IOException {
        try(var stream=context.getAssets().open("adi-libraries.json")) {
            return new AdiLibraryManifest(new JSONObject(new String(stream.readAllBytes(),java.nio.charset.StandardCharsets.UTF_8)));
        }catch(JSONException invalid){throw new IOException("Invalid Apple library manifest");}
    }
    String expectedDigest(String name, String abi) throws JSONException {
        return value.getJSONObject("libraries").getJSONObject(abi).getJSONObject(name).getString("sha256");
    }
    public String verify(File file,String abi){return verify(file,file.getName(),abi);}
    /** Verifies {@code file} against the record for {@code name}, e.g. a download not yet renamed. */
    public String verify(File file,String name,String abi) {
        try {
            JSONObject record=value.getJSONObject("libraries").getJSONObject(abi).getJSONObject(name);
            if(file.length()!=record.getLong("size"))return "Apple authentication library size mismatch";
            MessageDigest digest=MessageDigest.getInstance("SHA-256");
            try(var input=new FileInputStream(file)) {byte[] block=new byte[8192];int n;while((n=input.read(block))!=-1)digest.update(block,0,n);}
            StringBuilder hex=new StringBuilder();for(byte b:digest.digest())hex.append(String.format(Locale.ROOT,"%02x",b&255));
            return hex.toString().equals(record.getString("sha256"))?null:"Apple authentication library hash mismatch";
        } catch(IOException|JSONException|NoSuchAlgorithmException invalid){return "Apple authentication library verification failed";}
    }
}
