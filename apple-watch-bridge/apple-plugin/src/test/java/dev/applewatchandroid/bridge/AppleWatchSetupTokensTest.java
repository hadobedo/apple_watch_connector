package dev.applewatchandroid.bridge;
import org.junit.Test;import java.util.*;import java.io.*;import static org.junit.Assert.*;
public class AppleWatchSetupTokensTest {
 private static final Map<String,String> CHECKSUMS=Map.of("com.apple.gs.idms.plt","49a816d5bba63bcb92998b61f60520f5e12fa3e18e30df25e65ab998af971b16","com.apple.gs.idmsdata","1245c5137cb70de9fcb82714d5837cadc2c5f149f660cf5bdb1117130441373c");
 private static AppleAccountCredentials account(boolean session){
  var values=new HashMap<String,Object>();
  if(session){byte[] key=new byte[32];for(int i=0;i<32;i++)key[i]=(byte)i;values.put("sk",key);values.put("c",new byte[]{1,2});values.put("GsIdmsToken","synthetic-idms-session");}
  return AppleAccountCredentials.verified("synthetic@example.invalid","synthetic-adsid","synthetic-host-pet-must-not-be-used",values);
 }
 private static byte[] encrypted(int index)throws IOException {
  try(var input=AppleWatchSetupTokensTest.class.getResourceAsStream("/accounts/setup-token-"+index+"-python.bin")){return input.readAllBytes();}
 }
 private static AppleAuthenticationClient.Reply reply(byte[] encrypted){return new AppleAuthenticationClient.Reply(200,
  AppleAuthenticationPlist.encode(Map.of("Response",Map.of("Status",Map.of("ec",0L),"et",encrypted))));}
 @Test public void postAuthenticationTokenRequestAndCiphertextMatchOfflineNativeIos17Sdk()throws Exception {
  // iOS 17.1.1 AppleIDAuthSupportCopyAppTokensOptions, synthetic inputs only.
  // Its network send was replaced; the native SDK accepted this encrypted response.
  byte[] nativeRequest,nativeResponse;
  try(var input=getClass().getResourceAsStream("/accounts/setup-token-ios17-post-auth-request.plist")){nativeRequest=input.readAllBytes();}
  try(var input=getClass().getResourceAsStream("/accounts/setup-token-ios17-native-response.plist")){nativeResponse=input.readAllBytes();}
  var expected=AppleAuthenticationPlist.decode(nativeRequest);var request=(Map<?,?>)expected.get("Request");
  var headers=new LinkedHashMap<String,String>();
  for(var entry:((Map<?,?>)request.get("cpd")).entrySet())if(entry.getKey() instanceof String key && key.startsWith("X-"))headers.put(key,(String)entry.getValue());
  byte[] key=new byte[32];for(int i=0;i<key.length;i++)key[i]=(byte)i;
  try(var account=AppleAccountCredentials.verified("synthetic@example.invalid","synthetic-alt-dsid","synthetic-unused-host-pet",
    Map.of("sk",key,"c",request.get("c"),"GsIdmsToken","synthetic-master"))) {
   byte[] before=account.encode();int[] calls={0};
   char[] token=AppleWatchSetupTokens.passwordless(account,()->headers,(endpoint,http,body)->{
    calls[0]++;var actual=AppleAuthenticationPlist.decode(body);assertEquals(expected.get("Header"),actual.get("Header"));
    var actualRequest=(Map<?,?>)actual.get("Request");assertEquals(request.keySet(),actualRequest.keySet());
    for(var entry:request.entrySet())if(entry.getValue() instanceof byte[] bytes)assertArrayEquals(bytes,(byte[])actualRequest.get(entry.getKey()));else assertEquals(entry.getValue(),actualRequest.get(entry.getKey()));
    return new AppleAuthenticationClient.Reply(200,nativeResponse.clone());
   },1800000000L);
   assertEquals(1,calls[0]);assertArrayEquals("synthetic-native-check-token".toCharArray(),token);Arrays.fill(token,'\0');
   assertArrayEquals(before,account.encode());
  }
 }
 @Test public void requestsExactNativeServicesWithIndependentChecksumAndAeadFixtures()throws Exception {
  try(var account=account(true)) {
   byte[] before=account.encode();var requested=new ArrayList<String>();
   AppleWatchSetupTokens.verifyAvailable(account,()->Map.of("X-MMe-Client-Info","synthetic-android-profile"),(endpoint,headers,body)->{
    assertEquals(AppleAuthenticationClient.Endpoint.GSA,endpoint);
    assertEquals(AppleAuthenticationProfile.CONTENT_TYPE,headers.get("Content-Type"));
    var envelope=AppleAuthenticationPlist.decode(body);var request=(Map<?,?>)envelope.get("Request");
    String service=(String)((List<?>)request.get("app")).get(0);requested.add(service);
    assertFalse(((Map<?,?>)request.get("cpd")).containsKey("bootstrap"));assertFalse(((Map<?,?>)request.get("cpd")).containsKey("pltauth"));
    assertEquals("apptokens",request.get("o"));assertEquals("synthetic-adsid",request.get("u"));assertEquals("synthetic-idms-session",request.get("t"));
    assertEquals(CHECKSUMS.get(service),HexFormat.of().formatHex((byte[])request.get("checksum")));
    assertEquals("iCloud",((Map<?,?>)request.get("cpd")).get("svct"));
    assertFalse(request.containsKey("password"));return reply(encrypted(AppleWatchSetupTokens.SERVICES.indexOf(service)));
   },1800000000L);
   assertEquals(AppleWatchSetupTokens.SERVICES,requested);assertArrayEquals(before,account.encode());
  }
 }
 @Test public void refusesMissingSessionAndDoesNotRelabelPet()throws Exception {
  try(var account=account(false)) {
   assertThrows(IOException.class,()->AppleWatchSetupTokens.verifyAvailable(account,()->Map.of(),(e,h,b)->{fail("No request without session keys");return null;},1800000000L));
  }
 }
 @Test public void proxiedSetupTokenKeepsWatchProofInNativeHeaderAndBodyLocations()throws Exception {
  try(var account=account(true);var context=NativeWatchBuddyContextTest.context()) {
   byte[] before=account.encode();int[] calls={0};
   char[] token=AppleWatchSetupTokens.passwordless(account,()->Map.of("X-Apple-I-MD","synthetic-host-otp"),context,(e,h,b)->{
    calls[0]++;assertEquals("synthetic-host-otp",h.get("X-Apple-I-MD"));assertEquals("synthetic-watch-otp",h.get("X-Apple-I-Proxied-MD"));
    var request=(Map<?,?>)AppleAuthenticationPlist.decode(b).get("Request");var cpd=(Map<?,?>)request.get("cpd");
    assertFalse(cpd.containsKey("bootstrap"));assertFalse(cpd.containsKey("pltauth"));
    assertEquals(NativeWatchBuddyContextTest.DEVICE,cpd.get("X-Mme-Proxied-Device-Id"));
    assertFalse(cpd.containsKey("X-Apple-I-Proxied-MD"));assertFalse(cpd.containsKey("X-MMe-Proxied-Client-Info"));
    assertEquals(CHECKSUMS.get("com.apple.gs.idms.plt"),HexFormat.of().formatHex((byte[])request.get("checksum")));
    return reply(encrypted(0));
   },1800000000L,0);
   assertEquals(1,calls[0]);assertArrayEquals("synthetic-setup-token".toCharArray(),token);Arrays.fill(token,'\0');assertArrayEquals(before,account.encode());
  }
 }
 @Test public void passwordlessSetupRequestsOnlyTheNativePltService()throws Exception {
  try(var account=account(true)) {
   int[] calls={0};char[] token=AppleWatchSetupTokens.passwordless(account,()->Map.of(),(e,h,b)->{
    calls[0]++;var request=(Map<?,?>)AppleAuthenticationPlist.decode(b).get("Request");
    assertEquals(List.of("com.apple.gs.idms.plt"),request.get("app"));return reply(encrypted(0));
   },1800000000L);
   assertEquals(1,calls[0]);assertArrayEquals("synthetic-setup-token".toCharArray(),token);Arrays.fill(token,'\0');
  }
 }
 @Test public void rejectsTamperingWrongServiceAndExpiredTokens()throws Exception {
  try(var account=account(true)) {
   byte[] forged=encrypted(0);forged[forged.length-1]^=1;
   assertThrows(IOException.class,()->AppleWatchSetupTokens.verifyAvailable(account,()->Map.of(),(e,h,b)->reply(forged),1800000000L));
   assertThrows(IOException.class,()->AppleWatchSetupTokens.verifyAvailable(account,()->Map.of(),(e,h,b)->reply(encrypted(1)),1800000000L));
   assertThrows(IOException.class,()->AppleWatchSetupTokens.verifyAvailable(account,()->Map.of(),(e,h,b)->reply(encrypted(0)),2000000000L));
  }
 }
 @Test public void retainsNumericAppleRefusalAndDoesNotRetry()throws Exception {
  try(var account=account(true)) {
   int[] calls={0};
   var failure=assertThrows(AppleAuthenticationClient.Failure.class,()->AppleWatchSetupTokens.verifyAvailable(account,()->Map.of(),(e,h,b)->{
    calls[0]++;return new AppleAuthenticationClient.Reply(200,AppleAuthenticationPlist.encode(Map.of("Response",Map.of("Status",Map.of("ec",-80046L)))));
   },1800000000L));
   assertEquals(Long.valueOf(-80046),failure.appleCode);assertEquals(AppleAuthenticationClient.Operation.APP_TOKENS,failure.operation);assertEquals(1,calls[0]);
  }
 }
}
