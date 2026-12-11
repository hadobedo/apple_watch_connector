package dev.applewatchandroid.bridge;

import static org.junit.Assert.*;
import java.nio.file.*;
import java.util.*;
import org.junit.*;
import org.junit.rules.TemporaryFolder;

public final class WatchAppInstallProgressTest {
    @Rule public TemporaryFolder temporary=new TemporaryFolder();

    @Test public void uploadCompletionIsNotInstallationAndRateUsesElapsedTime() {
        var progress=WatchAppInstallProgress.transfer(2_300_000,2_300_000,250_000);
        assertEquals("TRANSFERRING_DEVELOPER",progress.get("status"));
        assertEquals(9200L,progress.get("bytesPerSecond"));
        assertFalse(WatchAppInstallProgress.transfer(16384,2_300_000,100).containsKey("bytesPerSecond"));
    }

    @Test public void onlyWatchReportedValidPercentIsUsedDuringInstallation() {
        assertEquals(Map.of("status","INSTALLING","installPercent",42L),
                WatchAppInstallProgress.installation(Map.of("PercentComplete",42.9,"Status","VerifyingApplication","PrivateDetail","secret")));
        for(Object invalid:List.of(-1L,101L,Double.NaN,Double.POSITIVE_INFINITY,"50"))
            assertEquals(Map.of("status","INSTALLING"),WatchAppInstallProgress.installation(Map.of("PercentComplete",invalid)));
        assertEquals("INSTALLING",WatchAppInstallProgress.installation(Map.of("PercentComplete",100L)).get("status"));
    }

    @Test public void retainedProgressIsPairScopedAndDoesNotExportPrivateJobFields() throws Exception {
        Path files=temporary.newFolder().toPath();UUID job=UUID.randomUUID();String pair=UUID.randomUUID().toString();
        Path directory=files.resolve("watch-app-install").resolve(job.toString());Files.createDirectories(directory);
        WatchAppInstallProgress.select(files,job,pair,"Peepo");
        var progress=new LinkedHashMap<String,Object>(WatchAppInstallProgress.transfer(1_150_000,2_300_000,125_000));
        progress.put("profile",new byte[]{1,2,3});progress.put("token","secret");progress.put("nativeError",Map.of("Description","secret"));
        WatchAppSigningJobs.status(directory,progress);
        var read=WatchAppInstallProgress.read(files,pair);
        assertEquals(job,WatchAppInstallProgress.currentJob(files,pair));
        assertEquals("Peepo",read.get("appName"));assertEquals(1_150_000L,read.get("bytesSent"));
        assertTrue((Long)read.get("updatedAt")>0);assertFalse(read.containsKey("profile"));
        assertFalse(read.containsKey("token"));assertFalse(read.containsKey("nativeError"));
        assertTrue(WatchAppInstallProgress.read(files,"another-watch").isEmpty());
        assertNull(WatchAppInstallProgress.currentJob(files,"another-watch"));
        WatchAppSigningJobs.status(directory,"INSTALLED",null);
        assertEquals("INSTALLED",WatchAppInstallProgress.read(files,pair).get("status"));
    }

    @Test public void malformedSelectionCannotReadOutsideTheSelectedJob() throws Exception {
        Path files=temporary.newFolder().toPath();Path directory=files.resolve("watch-app-install");Files.createDirectories(directory);
        Files.write(directory.resolve("current.bplist"),AppleBinaryPropertyList.encode(Map.of("job","../other","pair","watch","name","Other")));
        assertTrue(WatchAppInstallProgress.read(files,"watch").isEmpty());assertNull(WatchAppInstallProgress.currentJob(files,"watch"));
    }

    @Test public void nonTerminalStatusWithoutLiveWorkerIsAbandonedAfterGrace() {
        long now=1_000_000_000L;
        for(String phase:List.of("SIGNED_READY","SIGNING_APP","REGISTERING_APP","SOMETHING_NEW")) {
            assertTrue(phase,WatchAppInstallProgress.abandoned(Map.of("status",phase,"updatedAt",now-60_000L),false,now));
            assertFalse(phase,WatchAppInstallProgress.abandoned(Map.of("status",phase,"updatedAt",now-60_000L),true,now));
            assertFalse(phase,WatchAppInstallProgress.abandoned(Map.of("status",phase,"updatedAt",now-1_000L),false,now));
        }
        for(String phase:WatchAppInstallProgress.TERMINAL)
            assertFalse(phase,WatchAppInstallProgress.abandoned(Map.of("status",phase,"updatedAt",0L),false,now));
        assertTrue(WatchAppInstallProgress.abandoned(null,false,now));
        assertTrue(WatchAppInstallProgress.abandoned(Map.of("status","SIGNING_APP"),false,now));
    }

    @Test public void abandonedCurrentJobIsFailedAndReleasedSoScreensRecover() throws Exception {
        Path files=temporary.newFolder().toPath();UUID job=UUID.randomUUID();String pair=UUID.randomUUID().toString();
        Path directory=files.resolve("watch-app-install").resolve(job.toString());Files.createDirectories(directory);
        Files.write(directory.resolve("source.ipa"),new byte[]{1});
        WatchAppInstallProgress.select(files,job,pair,"Peepo");
        WatchAppSigningJobs.status(directory,"SIGNED_READY",null);
        long later=System.currentTimeMillis()+WatchAppInstallProgress.ABANDONED_AFTER_MS+1;
        assertEquals("SIGNED_READY",WatchAppInstallProgress.read(files,pair,true,later).get("status"));
        assertTrue(Files.exists(directory.resolve("source.ipa")));
        var recovered=WatchAppInstallProgress.read(files,pair,false,later);
        assertEquals("FAILED",recovered.get("status"));assertEquals(WatchAppInstallProgress.INTERRUPTED,recovered.get("code"));
        assertFalse(Files.exists(directory.resolve("source.ipa")));assertTrue(Files.exists(directory.resolve("status.bplist")));
    }
}
