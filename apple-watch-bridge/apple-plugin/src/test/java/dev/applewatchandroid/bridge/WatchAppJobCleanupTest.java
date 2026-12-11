package dev.applewatchandroid.bridge;

import static org.junit.Assert.*;
import java.nio.file.*;
import java.nio.file.attribute.FileTime;
import java.util.*;
import java.util.stream.Collectors;
import org.junit.*;
import org.junit.rules.TemporaryFolder;

public final class WatchAppJobCleanupTest {
    @Rule public TemporaryFolder temporary=new TemporaryFolder();
    private static final long HOUR=60*60*1000L;

    @Test public void finishedJobKeepsOnlyItsStatus() throws Exception {
        Path files=temporary.newFolder().toPath();Path job=job(files,UUID.randomUUID());
        WatchAppSigningJobs.status(job,"SIGNING_APP",null);
        assertTrue(Files.exists(job.resolve("source.ipa")));
        WatchAppSigningJobs.status(job,"FAILED","APP_SIGNING_FAILED");
        assertEquals(Set.of("status.bplist"),names(job));
        assertEquals("FAILED",WatchAppInstallProgress.status(job).get("status"));
    }

    @Test public void sweepNeverRemovesTheCurrentRunningJob() throws Exception {
        Path files=temporary.newFolder().toPath();long now=System.currentTimeMillis();
        UUID currentId=UUID.randomUUID();Path current=job(files,currentId);
        WatchAppInstallProgress.select(files,currentId,"watch","App");
        status(current,"TRANSFERRING_DEVELOPER",now-10*HOUR);age(current,now-10*HOUR);
        WatchAppJobCleanup.sweepJobs(files,null,0,now);
        assertTrue(Files.exists(current.resolve("source.ipa")));assertTrue(Files.exists(current.resolve("Application.app/Info.plist")));

        status(current,"INSTALLED",now);
        WatchAppJobCleanup.sweepJobs(files,null,0,now);
        assertEquals(Set.of("status.bplist"),names(current));
        assertEquals(currentId,WatchAppInstallProgress.currentJob(files,"watch"));
    }

    @Test public void sweepRemovesFinishedReplacedAndAbandonedJobsOnly() throws Exception {
        Path files=temporary.newFolder().toPath();long now=System.currentTimeMillis();
        WatchAppInstallProgress.select(files,UUID.randomUUID(),"watch","Other");
        Path finished=job(files,UUID.randomUUID());status(finished,"CANCELLED",now);
        Path abandoned=job(files,UUID.randomUUID());status(abandoned,"SIGNING_APP",now-2*HOUR);
        Path running=job(files,UUID.randomUUID());status(running,"SIGNING_APP",now-60_000);
        Path oldImport=job(files,UUID.randomUUID());age(oldImport,now-7*HOUR);
        Path freshImport=job(files,UUID.randomUUID());age(freshImport,now-60_000);
        UUID keptId=UUID.randomUUID();Path kept=job(files,keptId);status(kept,"FAILED",now);
        Path unrelated=files.resolve("watch-app-install/not-a-job");Files.createDirectories(unrelated);

        WatchAppJobCleanup.sweepJobs(files,keptId,WatchAppJobCleanup.UNSIGNED_IMPORT_RETENTION_MS,now);
        assertFalse(Files.exists(finished));assertFalse(Files.exists(abandoned));assertFalse(Files.exists(oldImport));
        assertTrue(Files.exists(running.resolve("source.ipa")));assertTrue(Files.exists(freshImport.resolve("source.ipa")));
        assertTrue(Files.exists(kept));assertTrue(Files.exists(unrelated));
        assertTrue(Files.exists(files.resolve("watch-app-install/current.bplist")));

        // A new import replaces any unsigned one immediately, but still leaves running jobs alone.
        WatchAppJobCleanup.sweepJobs(files,null,0,now);
        assertFalse(Files.exists(freshImport));assertTrue(Files.exists(running.resolve("source.ipa")));
    }

    @Test public void expiredDeveloperServiceRequestsAreRemoved() throws Exception {
        Path files=temporary.newFolder().toPath();long now=System.currentTimeMillis();
        Path old=service(files,UUID.randomUUID());age(old,now-HOUR);
        Path fresh=service(files,UUID.randomUUID());age(fresh,now-60_000);
        WatchAppJobCleanup.sweepServices(files,now);
        assertFalse(Files.exists(old));assertTrue(Files.exists(fresh.resolve("request.bplist")));
    }

    private static Path job(Path files,UUID id) throws Exception {
        Path directory=files.resolve("watch-app-install").resolve(id.toString());
        Files.createDirectories(directory.resolve("Application.app"));
        for(String name:List.of("source.ipa","summary.bplist","app.streamzip","developer.streamzip","install.bplist","Application.app/Info.plist"))
            Files.write(directory.resolve(name),new byte[]{1,2,3});
        return directory;
    }
    private static Path service(Path files,UUID id) throws Exception {
        Path directory=files.resolve("watch-developer-services").resolve(id.toString());Files.createDirectories(directory);
        Files.write(directory.resolve("request.bplist"),new byte[]{1});return directory;
    }
    private static void status(Path job,String phase,long updatedAt) throws Exception {
        Files.write(job.resolve("status.bplist"),AppleBinaryPropertyList.encode(Map.of("status",phase,"updatedAt",updatedAt)));
        if(WatchAppInstallProgress.terminal(phase))WatchAppJobCleanup.releaseArtifacts(job);
    }
    private static void age(Path directory,long time) throws Exception {
        try(var entries=Files.walk(directory)){for(Path entry:entries.collect(Collectors.toList()))Files.setLastModifiedTime(entry,FileTime.fromMillis(time));}
    }
    private static Set<String> names(Path directory) throws Exception {
        try(var entries=Files.list(directory)){return entries.map(entry->entry.getFileName().toString()).collect(Collectors.toSet());}
    }
}
