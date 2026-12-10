package dev.applewatchandroid.bridge;

import org.junit.Test;
import java.util.*;
import static org.junit.Assert.*;

public class AppleAccountCredentialsTest {
    @Test public void onlyHostTokensSurviveEncodingAndSourceByteArrayDestruction() {
        byte[] sk={1,2,3},challenge={4,5};
        try(var account=AppleAccountCredentials.verified("synthetic@example.invalid","synthetic-id","synthetic-pet",
                Map.of("GsIdmsToken","synthetic-idms","sk",sk,"c",challenge,"password","never-stored","unrelated","not-stored"))) {
            Arrays.fill(sk,(byte)0);Arrays.fill(challenge,(byte)0);
            byte[] bytes=account.encode();var fields=AppleAuthenticationPlist.decode(bytes);
            assertEquals(Set.of("version","username","accountId","pet","idmsToken","sk","c"),fields.keySet());
            assertArrayEquals(new byte[]{1,2,3},(byte[])fields.get("sk"));
            try(var restored=AppleAccountCredentials.decode(bytes)) {
                assertEquals("synthetic@example.invalid",restored.username());assertEquals("synthetic-pet",restored.passwordEquivalentToken());
            }
            Arrays.fill(bytes,(byte)0);
        }
    }
    @Test public void malformedCredentialRecordsAndClosedAccountsCannotExposeTokens() {
        var account=AppleAccountCredentials.verified("synthetic@example.invalid","id","pet",Map.of());
        var fields=AppleAuthenticationPlist.decode(account.encode());fields.put("password","forbidden");
        assertThrows(IllegalArgumentException.class,()->AppleAccountCredentials.decode(AppleBinaryPropertyList.encode(fields)));
        fields.remove("password");fields.put("pet","");
        assertThrows(IllegalArgumentException.class,()->AppleAccountCredentials.decode(AppleBinaryPropertyList.encode(fields)));
        account.close();assertThrows(IllegalStateException.class,account::passwordEquivalentToken);
    }
}
