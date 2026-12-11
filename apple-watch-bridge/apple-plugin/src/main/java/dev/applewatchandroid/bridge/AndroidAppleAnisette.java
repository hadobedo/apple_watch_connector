package dev.applewatchandroid.bridge;

import android.content.Context;
import android.os.Build;
import java.io.*;
import java.util.*;
import dev.applewatchandroid.bridge.appleauth.*;

/** Only instantiated in the dedicated Android Apple-authentication process. No public server or iPhone. */
final class AndroidAppleAnisette implements AppleAuthenticationClient.Anisette {
    private final Context context;private AdiLibrary library;private AnisetteHeaders producer;
    AndroidAppleAnisette(Context context){this.context=context.getApplicationContext();}
    synchronized void prepare() throws IOException {
        if(producer!=null)return;
        if(!android.app.Application.getProcessName().endsWith(":apple_auth"))throw new IllegalStateException("Apple native authentication requires its dedicated process");
        if(!Arrays.asList(Build.SUPPORTED_ABIS).contains("arm64-v8a"))throw new IOException("Local Apple authentication requires arm64");
        File root=new File(context.getNoBackupFilesDir(),"apple-auth"),libs=new File(root,"libraries"),state=new File(root,"provisioning");
        List<String> names=List.of("libc++_shared.so","libstoreservicescore.so","libCoreADI.so");
        var manifest=AdiLibraryManifest.load(context);
        // Prefer the user's installed Apple Music when it carries the reviewed library versions;
        // whatever is still missing comes from the pinned CDN download as before.
        AppleMusicInventory.copyPinnedFromInstalled(context,libs,manifest);
        AdiLibraryFetcher.fetchInto(libs,"arm64-v8a",names,manifest::verify);
        for(String name:names){
            File library=new File(libs,name);String error=manifest.verify(library,"arm64-v8a");
            // An unverified file must not block later attempts: delete it so the next prepare fetches it again.
            if(error!=null){if(!library.delete() && library.exists())error+="; could not remove it";throw new IOException(error);}
        }
        System.loadLibrary("CoreFoundation");System.loadLibrary("mediaplatform");
        var identity=AdiDeviceIdentity.load(context);
        try {
            library=AdiLibrary.open(libs,List.of("libc++_shared.so","libstoreservicescore.so"));
            library.initialise(libs,state,identity.adiIdentifier());
            if(NativeAdi.generatedStubCalls()!=0)throw new IOException("Apple authentication library requires unsupported platform functions");
            new AdiProvisioning(identity,library).provisionIfNeeded(AdiProvisioning.ANONYMOUS_DS_ID);
            if(NativeAdi.generatedStubCalls()!=0)throw new IOException("Apple authentication library requires unsupported platform functions");
            producer=new AnisetteHeaders(library,identity);
        } catch(AdiLibrary.AdiUnavailableException|AdiProvisioning.ProvisioningException invalid) {
            throw new IOException("Local Apple device provisioning failed",invalid);
        }
    }
    public synchronized Map<String,String> headers() throws IOException {
        prepare();try{
            Map<String,String> headers=producer.generate(AdiProvisioning.ANONYMOUS_DS_ID);
            if(NativeAdi.generatedStubCalls()!=0)throw new IOException("Apple authentication library requires unsupported platform functions");
            return headers;
        }
        catch(AdiLibrary.AdiUnavailableException invalid){throw new IOException("Local Apple device data unavailable",invalid);}
    }
}
