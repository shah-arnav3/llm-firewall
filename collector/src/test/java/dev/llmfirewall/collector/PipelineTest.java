package dev.llmfirewall.collector;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.llmfirewall.collector.coverage.CoverageCounters;
import dev.llmfirewall.collector.coverage.CoverageMetric;
import java.time.Clock;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

@Timeout(10)
class PipelineTest {

    private final CoverageCounters coverage = new CoverageCounters(10, Clock.systemDefaultZone());

    @Test
    void runsEveryItemOnTheWorkersAndCloseFinishesTheQueue() throws InterruptedException {
        final List<Integer> done = new CopyOnWriteArrayList<>();
        final Set<String> threads = ConcurrentHashMap.newKeySet();
        try (Pipeline<Integer> pipeline = new Pipeline<>(2, 4, i -> {
            threads.add(Thread.currentThread().getName());
            done.add(i);
        }, coverage)) {
            for (int i = 0; i < 50; i++) {
                pipeline.submit(i);
            }
        }
        assertEquals(50, done.size(), "close runs what was queued");
        assertEquals(50, Set.copyOf(done).size());
        assertTrue(threads.stream().allMatch(t -> t.startsWith("capture-worker-")), threads.toString());
    }

    @Test
    void submitBlocksWhileTheQueueIsFull() throws InterruptedException {
        final CountDownLatch started = new CountDownLatch(1);
        final CountDownLatch release = new CountDownLatch(1);
        try (Pipeline<Integer> pipeline = new Pipeline<>(1, 1, i -> {
            started.countDown();
            awaitQuietly(release);
        }, coverage)) {
            pipeline.submit(1);
            assertTrue(started.await(5, TimeUnit.SECONDS));
            pipeline.submit(2);  // Fills the queue while the worker is busy.
            final Thread submitter = Thread.ofPlatform().start(() -> {
                try {
                    pipeline.submit(3);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            });
            while (submitter.getState() != Thread.State.WAITING) {
                Thread.onSpinWait();
            }
            release.countDown();
            submitter.join();
        }
    }

    @Test
    void aFailingItemIsCountedAndTheRestStillRun() throws InterruptedException {
        final List<Integer> done = new CopyOnWriteArrayList<>();
        try (Pipeline<Integer> pipeline = new Pipeline<>(1, 4, i -> {
            if (i == 2) {
                throw new IllegalStateException("secret content");
            }
            done.add(i);
        }, coverage)) {
            for (int i = 1; i <= 3; i++) {
                pipeline.submit(i);
            }
        }
        assertEquals(List.of(1, 3), done);
        assertEquals(List.of(CoverageMetric.CAPTURE_FAILURE + " 1"),
                     coverage.drain().stream().map(d -> d.metric() + " " + d.delta()).toList());
    }

    @Test
    void submitAfterCloseAndBadSizesAreRejected() {
        final Pipeline<Integer> pipeline = new Pipeline<>(1, 1, i -> {}, coverage);
        pipeline.close();
        assertThrows(IllegalStateException.class, () -> pipeline.submit(1));
        assertThrows(IllegalArgumentException.class, () -> new Pipeline<Integer>(0, 1, i -> {}, coverage));
        assertThrows(IllegalArgumentException.class, () -> new Pipeline<Integer>(1, 0, i -> {}, coverage));
    }

    private static void awaitQuietly(CountDownLatch latch) {
        try {
            latch.await();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
