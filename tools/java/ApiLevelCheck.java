import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.regex.*;
import java.util.zip.*;

/**
 * Checks compiled classes against the Android SDK API database (platforms/android-N/data/api-versions.xml).
 *
 * Every class, method and field reference into the platform namespaces is resolved through the
 * database (walking extends/implements), and its "since" level is compared with the minimum SDK.
 * A platform jar alone is not enough: android-33/android.jar still lists some API 34 members,
 * such as Stream.toList().
 *
 * Classes whose simple name contains an allowed suffix (default: Api34, Api35, Api36) are reported
 * as GUARDED: they must only be loaded behind a Build.VERSION.SDK_INT check. Any other class with a
 * newer reference is reported as NEWER and needs either an inline SDK_INT guard (review by hand)
 * or a move into a guarded class.
 *
 * Usage: java ApiLevelCheck.java <api-versions.xml> <minSdk> <classes dir or jar>...
 */
public final class ApiLevelCheck {
    private static final String[] PLATFORM = {"java/", "javax/", "android/", "dalvik/", "org/json/", "org/xml/", "org/w3c/"};
    private static final String[] GUARDED_SUFFIXES = {"Api34", "Api35", "Api36"};
    /** Rewritten by D8 desugaring (records, lambdas, string concatenation) or shipped as a library. */
    private static final Set<String> DESUGARED = Set.of("java/lang/Record", "java/lang/runtime/ObjectMethods",
            "java/lang/invoke/StringConcatFactory", "java/lang/invoke/LambdaMetafactory");
    private static final String[] LIBRARY = {"android/support/"};

    record Ref(int kind, String owner, String name, String desc) {}
    static final class Info {
        String name; Set<String> classRefs = new HashSet<>(); List<Ref> refs = new ArrayList<>();
    }
    static final class Api {
        int since = 1; List<String> supers = new ArrayList<>(); Map<String, Integer> members = new HashMap<>();
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 3) { System.err.println("usage: ApiLevelCheck <api-versions.xml> <minSdk> <classes>..."); System.exit(2); }
        Map<String, Api> api = readApi(Path.of(args[0]));
        int minSdk = Integer.parseInt(args[1]);
        Map<String, Info> app = new TreeMap<>();
        for (int i = 2; i < args.length; i++) {
            Path p = Path.of(args[i]);
            if (Files.isDirectory(p)) {
                try (var walk = Files.walk(p)) {
                    for (Path f : (Iterable<Path>) walk.filter(x -> x.toString().endsWith(".class"))::iterator) {
                        Info info = parse(Files.readAllBytes(f)); app.put(info.name, info);
                    }
                }
            } else readJar(p, app);
        }
        int newer = 0, guarded = 0;
        for (Info info : app.values()) {
            Set<String> found = new TreeSet<>();
            for (String c : info.classRefs) {
                String n = elementClass(c);
                if (n == null || !isPlatform(n) || app.containsKey(n)) continue;
                Api a = api.get(n);
                if (a == null) found.add("class " + n + " (not in SDK)");
                else if (a.since > minSdk) found.add("class " + n + " since " + a.since);
            }
            for (Ref r : info.refs) {
                if (r.owner.startsWith("[")) continue; // array clone()/length
                String owner = r.owner;
                if (!isPlatform(owner) || app.containsKey(owner)) continue;
                if (owner.equals("java/lang/invoke/MethodHandle") || owner.equals("java/lang/invoke/VarHandle")) continue;
                if (!api.containsKey(owner)) continue; // already reported as a class
                String key = r.kind == 9 ? r.name : r.name + r.desc;
                Integer since = resolve(api, owner, key, new HashSet<>());
                if (since == null) found.add((r.kind == 9 ? "field " : "method ") + owner + "." + key + " (not in SDK)");
                else if (since > minSdk) found.add((r.kind == 9 ? "field " : "method ") + owner + "." + key + " since " + since);
            }
            if (found.isEmpty()) continue;
            String simple = info.name.substring(info.name.lastIndexOf('/') + 1);
            boolean isGuarded = Arrays.stream(GUARDED_SUFFIXES).anyMatch(simple::contains);
            System.out.println((isGuarded ? "GUARDED " : "NEWER   ") + info.name.replace('/', '.'));
            for (String m : found) System.out.println("    " + m);
            if (isGuarded) guarded++; else newer++;
        }
        System.out.println("checked=" + app.size() + " classes against API " + minSdk
                + "; classes needing review=" + newer + "; guarded classes=" + guarded);
        System.exit(newer == 0 ? 0 : 1);
    }

    static boolean isPlatform(String n) {
        if (DESUGARED.contains(n)) return false;
        for (String p : LIBRARY) if (n.startsWith(p)) return false;
        for (String p : PLATFORM) if (n.startsWith(p)) return true;
        return false;
    }
    static String elementClass(String c) {
        if (!c.startsWith("[")) return c;
        int i = 0; while (c.charAt(i) == '[') i++;
        return c.charAt(i) == 'L' ? c.substring(i + 1, c.length() - 1) : null;
    }
    /** The member's since level, at least its declaring class's; null if no supertype declares it. */
    static Integer resolve(Map<String, Api> api, String owner, String key, Set<String> seen) {
        if (owner == null || !seen.add(owner)) return null;
        Api a = api.get(owner);
        if (a == null) return null;
        Integer m = a.members.get(key);
        if (m == null && key.contains(")")) {
            // The database lists only the erased return type of covariant overrides (ByteBuffer.position).
            String params = key.substring(0, key.indexOf(')') + 1);
            for (var e : a.members.entrySet()) if (e.getKey().startsWith(params)) { m = e.getValue(); break; }
        }
        if (m != null) return Math.max(m, a.since);
        Integer best = null;
        for (String s : a.supers) {
            Integer v = resolve(api, s, key, seen);
            if (v != null && (best == null || v < best)) best = v;
        }
        return best;
    }

    static Map<String, Api> readApi(Path xml) throws IOException {
        Map<String, Api> out = new HashMap<>();
        Pattern name = Pattern.compile("name=\"([^\"]+)\""), since = Pattern.compile("since=\"(\\d+)\""),
                removed = Pattern.compile("removed=\"(\\d+)\"");
        Api current = null;
        for (String line : Files.readAllLines(xml)) {
            String t = line.trim();
            Matcher n = name.matcher(t);
            if (!n.find()) { if (t.startsWith("</class")) current = null; continue; }
            Matcher s = since.matcher(t);
            int level = s.find() ? Integer.parseInt(s.group(1)) : 1;
            if (removed.matcher(t).find()) { if (t.startsWith("<class")) current = new Api(); continue; }
            if (t.startsWith("<class")) {
                current = new Api(); current.since = level; out.put(n.group(1), current);
            } else if (current != null && (t.startsWith("<extends") || t.startsWith("<implements"))) {
                current.supers.add(n.group(1));
            } else if (current != null && (t.startsWith("<method") || t.startsWith("<field"))) {
                current.members.put(n.group(1).replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&"), level);
            }
        }
        return out;
    }

    static void readJar(Path jar, Map<String, Info> out) throws IOException {
        try (ZipFile zip = new ZipFile(jar.toFile())) {
            for (var e = zip.entries(); e.hasMoreElements(); ) {
                ZipEntry entry = e.nextElement();
                if (!entry.getName().endsWith(".class") || entry.getName().startsWith("META-INF/")) continue;
                try (InputStream in = zip.getInputStream(entry)) { Info info = parse(in.readAllBytes()); out.put(info.name, info); }
            }
        }
    }

    static Info parse(byte[] b) throws IOException {
        DataInputStream in = new DataInputStream(new ByteArrayInputStream(b));
        if (in.readInt() != 0xCAFEBABE) throw new IOException("not a class");
        in.readUnsignedShort(); in.readUnsignedShort();
        int n = in.readUnsignedShort();
        Object[] cp = new Object[n]; int[] tag = new int[n]; int[][] pair = new int[n][];
        for (int i = 1; i < n; i++) {
            int t = in.readUnsignedByte(); tag[i] = t;
            switch (t) {
                case 1 -> cp[i] = in.readUTF();
                case 3, 4 -> in.readInt();
                case 5, 6 -> { in.readLong(); i++; }
                case 7, 8, 16, 19, 20 -> pair[i] = new int[]{in.readUnsignedShort()};
                case 9, 10, 11, 12, 17, 18 -> pair[i] = new int[]{in.readUnsignedShort(), in.readUnsignedShort()};
                case 15 -> { in.readUnsignedByte(); in.readUnsignedShort(); }
                default -> throw new IOException("bad constant tag " + t);
            }
        }
        Info info = new Info();
        in.readUnsignedShort();
        info.name = (String) cp[pair[in.readUnsignedShort()][0]];
        for (int i = 1; i < n; i++) {
            if (tag[i] == 7) info.classRefs.add((String) cp[pair[i][0]]);
            if (tag[i] == 9 || tag[i] == 10 || tag[i] == 11) {
                String owner = (String) cp[pair[pair[i][0]][0]];
                int[] nt = pair[pair[i][1]];
                info.refs.add(new Ref(tag[i], owner, (String) cp[nt[0]], (String) cp[nt[1]]));
            }
        }
        return info;
    }
}
