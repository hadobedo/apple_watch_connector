package dev.applewatchandroid.bridge;

/** Protocol identity for the Apple Music Android libraries that generate local device proofs. */
public final class AppleAuthenticationProfile {
    private AppleAuthenticationProfile() { }
    public static final String USER_AGENT="akd/1.0 CFNetwork/808.1.4";
    public static final String CONTENT_TYPE="text/xml";
    public static String clientInfo(String model,String release,String build) {
        return "<"+clean(model)+"><Android; "+clean(release)+"; "+clean(build)
                +"><com.apple.AuthKit/1 (com.apple.android.music/4.9.6)>";
    }
    private static String clean(String value) {
        if(value==null || value.isBlank() || value.length()>256)throw new IllegalArgumentException("Invalid Android authentication profile");
        return value.replaceAll("[<>;\\r\\n]","_");
    }
}
