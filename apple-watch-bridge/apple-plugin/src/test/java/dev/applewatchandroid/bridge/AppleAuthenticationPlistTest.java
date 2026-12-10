package dev.applewatchandroid.bridge;

import org.junit.Test;
import java.nio.charset.StandardCharsets;
import java.util.*;
import static org.junit.Assert.*;

public class AppleAuthenticationPlistTest {
    @Test public void recoveryAllowsLargerXmlAndBinaryWithoutRelaxingAuthenticationLimits() {
        String value="x".repeat(600*1024);
        byte[] xml=("<plist><dict><key>synthetic</key><string>"+value+"</string></dict></plist>").getBytes(StandardCharsets.UTF_8);
        byte[] binary=AppleBinaryPropertyList.encode(Map.of("synthetic",value));
        for(byte[] body:List.of(xml,binary)) {
            assertThrows(IllegalArgumentException.class,()->AppleAuthenticationPlist.decode(body));
            assertEquals(value,AppleAuthenticationPlist.decodeBounded(body,2*1024*1024).get("synthetic"));
            assertThrows(IllegalArgumentException.class,()->AppleAuthenticationPlist.decodeBounded(body,body.length-1));
        }
        assertThrows(IllegalArgumentException.class,()->AppleAuthenticationPlist.decodeBounded(new byte[2*1024*1024+1],2*1024*1024));
        for(int bound:new int[]{-1,0,2*1024*1024+1})assertThrows(IllegalArgumentException.class,()->AppleAuthenticationPlist.decodeBounded(xml,bound));
    }
    @Test public void appleXmlAndBinaryEnvelopesPreserveTypesAndEscapeCredentials() {
        var body=new LinkedHashMap<String,Object>();body.put("username","<&\"'\u00e9\ud83d\udcab@example.invalid");
        body.put("M1",new byte[]{0,1,(byte)255});body.put("iterations",2048L);body.put("flags",List.of(true,false,"s2k"));
        for(byte[] encoded:List.of(AppleAuthenticationPlist.encode(body),AppleBinaryPropertyList.encode(body))) {
            var parsed=AppleAuthenticationPlist.decode(encoded);assertEquals(body.get("username"),parsed.get("username"));
            assertArrayEquals((byte[])body.get("M1"),(byte[])parsed.get("M1"));assertEquals(body.get("flags"),parsed.get("flags"));
        }
    }
    @Test public void gsaRequestsIncludeTheApplePlistDeclarationRequiredByTheLiveEndpoint() {
        var fields=Map.of("Header",Map.of("Version","1.0.1"),"Request",Map.of("o","init","u",""));
        byte[] body=AppleAuthenticationPlist.encode(fields);String xml=new String(body,StandardCharsets.UTF_8);
        String declaration="<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">";
        assertTrue(xml.contains(declaration));assertTrue(xml.indexOf(declaration)<xml.indexOf("<plist"));
        assertEquals(fields,AppleAuthenticationPlist.decode(body));
    }
    @Test public void authDictionaryFragmentsPreserveEmptyContainersAndDateMetadata() {
        String xml="<dict><key>empty</key><dict/><key>list</key><array/><key>expiry</key><date>2040-01-01T00:00:00Z</date></dict>";
        for(String prefix:List.of("","<?xml version=\"1.0\" encoding=\"UTF-8\"?>")) {
            var parsed=AppleAuthenticationPlist.decode((prefix+xml).getBytes(StandardCharsets.UTF_8));
            assertEquals(Map.of(),parsed.get("empty"));assertEquals(List.of(),parsed.get("list"));
            assertEquals(java.time.Instant.parse("2040-01-01T00:00:00Z"),parsed.get("expiry"));
        }
        assertThrows(IllegalArgumentException.class,()->AppleAuthenticationPlist.decode("<dict><key>x</key><date>invalid</date></dict>".getBytes(StandardCharsets.UTF_8)));
    }
    @Test public void externalEntityCannotReadLocalFileOrNetwork() {
        String xml="<?xml version=\"1.0\"?><!DOCTYPE plist [<!ENTITY leak SYSTEM \"file:///etc/passwd\">]><plist><dict><key>leak</key><string>&leak;</string></dict></plist>";
        assertThrows(IllegalArgumentException.class,()->AppleAuthenticationPlist.decode(xml.getBytes(StandardCharsets.UTF_8)));
    }
    @Test public void decodingRetainsOnlyErrorClassAndFixedReasonWithoutPrivateValuesOrCause() {
        for(String text:List.of("<dict><key>private-owner</key><integer>private-value</integer></dict>",
                "<dict><key>private-owner</key><date>private-value</date></dict>")) {
            var failure=assertThrows(AppleAuthenticationPlist.DecodingException.class,()->AppleAuthenticationPlist.decode(text.getBytes(StandardCharsets.UTF_8)));
            assertEquals(text.contains("integer")?"NumberFormatException":"DateTimeParseException",failure.failureClass);
            assertEquals(text.contains("integer")?"NUMBER":"DATE",failure.reason);
            assertNull(failure.getCause());assertFalse(failure.toString().contains("private-"));
        }
    }
    @Test public void malformedOversizedAndInvalidCredentialStringsAreRejectedWithoutEchoingInput() {
        for(byte[] body:List.of(new byte[0],new byte[512*1024+1],"<html>edge error</html>".getBytes(StandardCharsets.UTF_8)))
            assertThrows(IllegalArgumentException.class,()->AppleAuthenticationPlist.decode(body));
        for(String text:List.of("private-secret\0","\ud800","\uffff")) {
            var error=assertThrows(IllegalArgumentException.class,()->AppleAuthenticationPlist.encode(Map.of("password",text)));
            assertEquals("Invalid Apple authentication plist",error.getMessage());
        }
    }
}
