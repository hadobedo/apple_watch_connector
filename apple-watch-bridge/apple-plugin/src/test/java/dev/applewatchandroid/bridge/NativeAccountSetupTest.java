package dev.applewatchandroid.bridge;

import java.util.*;
import org.junit.Test;
import static org.junit.Assert.*;

public class NativeAccountSetupTest {
    private static final UUID ID=UUID.randomUUID();
    private static String setup(char[] token) {
        return NativeAccountInstallCodec.setup(ID,"synthetic@example.invalid","synthetic-alt-dsid",token,
                new NativeAccountInstallCodec.Companion("synthetic-companion-profile",UUID.randomUUID()));
    }
    @Test public void nativeSetupCarriesIssuedPltAndIdentityWithoutPasswordOrAuthenticationClaim() {
        char[] token="synthetic-issued-plt".toCharArray();String command=setup(token);assertArrayEquals(new char[token.length],token);
        assertFalse(OperationalCommandPolicy.isAllowed(command));
        var root=(Map<?,?>)AppleBinaryPropertyList.decode(NativeAccountInstallCodec.payload(command,ID));var objects=(List<?>)root.get("$objects");
        var reader=new NativeAccountSyncCodec.Reader(objects);var message=reader.dictionary(((Map<?,?>)root.get("$top")).get("root"));
        var payload=reader.dictionary(message.get("pld"));assertEquals("new",reader.value(payload.get("cmd")));
        var account=reader.object(payload.get("acc"),"ACAccount");assertEquals(false,reader.value(account.get("authenticated")));
        assertFalse(account.containsKey("credential"));
        assertEquals("synthetic-alt-dsid",reader.value(reader.dictionary(account.get("accountProperties")).get("altDSID")));
        var options=reader.dictionary(payload.get("opt"));assertEquals("synthetic-issued-plt",reader.value(options.get("AASaveOptionPasswordlessToken")));
        assertFalse(objects.contains("password"));assertFalse(options.containsKey("AASaveOptionIdmsDataToken"));
        assertThrows(IllegalArgumentException.class,()->NativeAccountInstallCodec.payload(command,UUID.randomUUID()));
    }
    @Test public void refusesChangedAuthenticationFlagsMissingIdentityAndMalformedTokenArchive() {
        String command=setup("synthetic-issued-plt".toCharArray());
        var root=(Map<?,?>)AppleBinaryPropertyList.decode(NativeAccountInstallCodec.payload(command,ID));var changed=new HashMap<Object,Object>(root);
        var objects=new ArrayList<Object>((List<?>)root.get("$objects"));changed.put("$objects",objects);objects.set(objects.indexOf(false),true);
        assertFalse(OperationalCommandPolicy.isAllowed(NativeAccountInstallCodec.SETUP+Base64.getEncoder().encodeToString(AppleBinaryPropertyList.encode(changed))));
        char[] token="synthetic-issued-plt".toCharArray();
        assertThrows(IllegalArgumentException.class,()->NativeAccountInstallCodec.setup(ID,"synthetic@example.invalid","",token,
                new NativeAccountInstallCodec.Companion("synthetic-companion-profile",UUID.randomUUID())));
        assertArrayEquals(new char[token.length],token);
    }
    @Test public void companionIdentifierPreservesTheAuthenticationProviderStringExactly() {
        String provider="ABCDEFAB-CDEF-ABCD-EFAB-CDEFABCDEFAB";
        assertNotEquals(provider,UUID.fromString(provider).toString());
        var companion=new NativeAccountInstallCodec.Companion("synthetic-profile",provider);
        for(String command:List.of(NativeAccountInstallCodec.setup(ID,"synthetic@example.invalid","synthetic-alt-dsid","synthetic-plt".toCharArray(),companion),
                NativeAccountInstallCodec.command(ID,"synthetic@example.invalid","synthetic-password".toCharArray(),companion))) {
            var root=(Map<?,?>)AppleBinaryPropertyList.decode(NativeAccountInstallCodec.payload(command,ID));
            var reader=new NativeAccountSyncCodec.Reader((List<?>)root.get("$objects"));
            var message=reader.dictionary(((Map<?,?>)root.get("$top")).get("root"));
            var options=reader.dictionary(reader.dictionary(message.get("pld")).get("opt"));
            assertEquals(provider,reader.value(options.get("AASaveOptionCompanionDeviceUDID")));
        }
    }
}
