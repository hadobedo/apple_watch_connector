package dev.applewatchandroid.bridge;

import java.util.*;

/** Only Watch-reported hardware fields for a private authentication-target read. */
final class NativeWatchAuthTarget {
    record Observation(Map<String,String> fields,List<String> propertyNames) {
        @Override public String toString(){return "WatchAuthTarget[fieldNames="+fields.keySet()+", propertyCount="+propertyNames.size()+"]";}
    }
    static Observation observe(List<NanoRegistryPropertyCodec.Property> properties) {
        var fields=new LinkedHashMap<String,String>();var names=new ArrayList<String>();
        for(var property:properties) {
            names.add(property.name);
            String key=switch(property.name.toLowerCase(Locale.ROOT)) {
                case "udid"->"UDID";
                case "serialnumber"->"serialNumber";
                case "producttype"->"productType";
                case "systemname"->"systemName";
                case "systemversion"->"systemVersion";
                case "buildversion","systembuildversion"->"buildVersion";
                case "marketingversion"->"marketingVersion";
                case "buildstring"->"buildString";
                default->null;
            };
            var value=property.value;
            if(key==null || value==null || value.isError || value.hasIsSet && !value.isSet)continue;
            String text=value.stringValue;
            if(text==null && value.dataValue!=null && value.dataValue.length<=256) {
                boolean ascii=true;for(byte b:value.dataValue)if(b<32 || b>126){ascii=false;break;}
                if(ascii)text=new String(value.dataValue,java.nio.charset.StandardCharsets.US_ASCII);
            }
            if(text==null)continue;
            if(text.isBlank() || text.length()>256 || text.chars().anyMatch(c->c<32 || c>126))continue;
            String previous=fields.putIfAbsent(key,text);
            if(previous!=null && !previous.equals(text))throw new IllegalArgumentException("Conflicting Watch authentication target fields");
        }
        return new Observation(Map.copyOf(fields),List.copyOf(names));
    }
}
