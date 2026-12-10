package dev.applewatchandroid.bridge;

import java.nio.charset.StandardCharsets;
import java.util.*;

/** Bounded Apple authentication plist envelope. Values never enter exception messages. */
final class AppleAuthenticationPlist {
    private static final int MAX=512*1024;
    static final class DecodingException extends IllegalArgumentException {
        final String failureClass,reason;
        DecodingException(Exception failure){
            super("Invalid Apple authentication plist");failureClass=failure.getClass().getSimpleName();
            String message=failure.getMessage();
            reason=failure instanceof NumberFormatException?"NUMBER":failure instanceof java.time.format.DateTimeParseException?"DATE"
                    :message!=null && message.startsWith("unsupported plist element:")?"ELEMENT":"DOCUMENT";
        }
    }
    static byte[] encode(Object value) {
        // GSA rejects an otherwise valid XML plist without Apple's standard declaration with HTTP 404.
        var xml=new StringBuilder("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                +"<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n"
                +"<plist version=\"1.0\">");
        append(xml,value,0);xml.append("</plist>");byte[] bytes=xml.toString().getBytes(StandardCharsets.UTF_8);
        if(bytes.length>MAX)throw invalid();return bytes;
    }
    static Map<String,Object> decode(byte[] bytes) {
        return decodeBounded(bytes,MAX);
    }
    /** Recovery listings have their own transport bound; ordinary authentication retains its limit. */
    static Map<String,Object> decodeBounded(byte[] bytes,int maximumLength) {
        return decode(bytes,maximumLength,false);
    }
    static Map<String,Object> decodeRecoveryMetadata(byte[] bytes) {
        return decode(bytes,256*1024,true);
    }
    private static Map<String,Object> decode(byte[] bytes,int maximumLength,boolean recoveryMetadata) {
        if(maximumLength<1 || maximumLength>2*1024*1024 || bytes==null || bytes.length==0 || bytes.length>maximumLength)throw invalid();
        Object value;
        try {value=bytes[0]=='b'?(recoveryMetadata?AppleBinaryPropertyList.decodeUnsigned64Bounded(bytes, maximumLength):AppleBinaryPropertyList.decodeBounded(bytes,maximumLength)):ActivationResponseCanonicalizer.parseXmlDictionary(bytes);}
        catch(Exception malformed){throw new DecodingException(malformed);}
        if(!(value instanceof Map<?,?> map))throw invalid();
        var result=new LinkedHashMap<String,Object>();
        for(var entry:map.entrySet()){if(!(entry.getKey() instanceof String key))throw invalid();result.put(key,entry.getValue());}
        return result;
    }
    private static void append(StringBuilder out,Object value,int depth) {
        if(depth>16 || out.length()>MAX)throw invalid();
        if(value instanceof Map<?,?> map) {
            if(map.size()>128)throw invalid();out.append("<dict>");
            for(var entry:map.entrySet()){if(!(entry.getKey() instanceof String key))throw invalid();out.append("<key>").append(escape(key)).append("</key>");append(out,entry.getValue(),depth+1);}out.append("</dict>");
        } else if(value instanceof List<?> list) {
            if(list.size()>128)throw invalid();out.append("<array>");for(Object item:list)append(out,item,depth+1);out.append("</array>");
        } else if(value instanceof String text)out.append("<string>").append(escape(text)).append("</string>");
        else if(value instanceof byte[] data)out.append("<data>").append(Base64.getEncoder().encodeToString(data)).append("</data>");
        else if(value instanceof Boolean flag)out.append(flag?"<true/>":"<false/>");
        else if(value instanceof Integer || value instanceof Long)out.append("<integer>").append(value).append("</integer>");
        else throw invalid();
    }
    private static String escape(String text) {
        for(int i=0;i<text.length();i++) {
            char c=text.charAt(i);
            if(c<32 && c!='\n' && c!='\r' && c!='\t')throw invalid();
            if(Character.isHighSurrogate(c)){if(i+1>=text.length() || !Character.isLowSurrogate(text.charAt(++i)))throw invalid();}
            else if(Character.isLowSurrogate(c) || c==0xfffe || c==0xffff)throw invalid();
        }
        return text.replace("&","&amp;").replace("<","&lt;").replace(">","&gt;").replace("\"","&quot;").replace("'","&apos;");
    }
    private static IllegalArgumentException invalid(){return new IllegalArgumentException("Invalid Apple authentication plist");}
}
