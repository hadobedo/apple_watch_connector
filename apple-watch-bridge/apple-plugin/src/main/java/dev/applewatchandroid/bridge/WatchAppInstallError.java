package dev.applewatchandroid.bridge;

import java.util.*;
import java.util.regex.Pattern;

/** Keeps error domain/code and known recovery conditions, never private NSError descriptions. */
final class WatchAppInstallError {
    private static final Pattern DOMAIN_CODE=Pattern.compile("([A-Za-z0-9_.-]{1,128})/(-?[0-9]{1,12})");
    record Details(Map<String,Object> diagnostics,boolean developerModeRequired,boolean freeProfileSourceRejected) { }
    static Details inspect(Map<?,?> reply) {
        var diagnostics=new LinkedHashMap<String,Object>();boolean developerMode=false,freeProfileSource=false;
        Object error=reply.get("ME");
        if(error instanceof String text) {
            var match=DOMAIN_CODE.matcher(text);
            if(match.matches()){diagnostics.put("domain",match.group(1));diagnostics.put("code",Long.parseLong(match.group(2)));}
        }
        if(reply.get("MEX") instanceof String identifier && identifier.matches("[A-Za-z][A-Za-z0-9_]{0,127}"))diagnostics.put("reason",identifier);
        for(String field:List.of("ME","MEX","MED"))if(reply.get(field) instanceof String text) {
            developerMode|=requiresDeveloperMode(text);freeProfileSource|=rejectsFreeProfileSource(text);
        }
        if(reply.get("IE") instanceof byte[] archive && archive.length<=65536) {
            try {
                // Inspect the bounded plist as data. No Objective-C classes or archive objects execute.
                Object decoded=AppleBinaryPropertyList.decodeBounded(archive,65536);
                if(decoded instanceof Map<?,?> map && map.get("$objects") instanceof List<?> objects && objects.size()<=1024)
                    for(Object value:objects)if(value instanceof String text) {
                        developerMode|=requiresDeveloperMode(text);freeProfileSource|=rejectsFreeProfileSource(text);
                    }
            }catch(IllegalArgumentException ignored){ }
        }
        if(developerMode)diagnostics.put("developerModeRequired",true);
        if(freeProfileSource)diagnostics.put("freeProfileSourceRejected",true);
        return new Details(Map.copyOf(diagnostics),developerMode,freeProfileSource);
    }
    private static boolean rejectsFreeProfileSource(String text) {
        if(text.length()>32768)return false;
        String normalized=text.toLowerCase(Locale.ROOT);
        return normalized.contains("authorized by a free provisioning profile")
                && normalized.contains("not allowed to be installed from this source");
    }
    private static boolean requiresDeveloperMode(String text) {
        if(text.length()>32768)return false;
        String normalized=text.toLowerCase(Locale.ROOT).replaceAll("[^a-z]", "");
        return normalized.contains("developermodedisabled") || normalized.contains("developermodeisdisabled")
                || normalized.contains("developermodenotenabled") || normalized.contains("developermodeisnotenabled")
                || normalized.contains("developermodehasnotbeenenabled");
    }
}
