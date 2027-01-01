package dev.llmfirewall.collector;

import dev.llmfirewall.collector.coverage.CoverageCounters;
import dev.llmfirewall.collector.coverage.CoverageMetric;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.function.Consumer;

/**
 * Hands work from the thread that reads the proxy's socket to worker threads, so
 * parsing, labeling, detection and storing run in parallel and off the reader. The
 * queue is bounded and {@link #submit} blocks while it is full: the reader then stops
 * reading, the proxy's own queue fills, and the proxy drops and counts the overflow, so
 * drops happen in one place. An item whose task throws is abandoned and counted as
 * CAPTURE_FAILURE; the other items and the worker carry on. Only the exception's class is
 * logged, since a message could quote content. Thread-safe.
 *
 * @param <T> the work item
 */
public final class Pipeline<T> implements AutoCloseable {

    private static final System.Logger LOG = System.getLogger(Pipeline.class.getName());

    /** An item, or the signal for one worker to stop. */
    private record Work<T>(T item, boolean stop) {}

    private final BlockingQueue<Work<T>> queue;
    private final Consumer<T> task;
    private final CoverageCounters coverage;
    private final List<Thread> workers = new ArrayList<>();
    private volatile boolean closed;

    /**
     * Starts the workers.
     *
     * @param workerThreads the number of workers, at least 1
     * @param queueCapacity items that may wait for a worker, at least 1
     * @param task          runs each item, on a worker; must be thread-safe
     */
    public Pipeline(int workerThreads, int queueCapacity, Consumer<T> task, CoverageCounters coverage) {
        if (workerThreads < 1 || queueCapacity < 1) {
            throw new IllegalArgumentException("workerThreads and queueCapacity must be at least 1");
        }
        this.queue = new ArrayBlockingQueue<>(queueCapacity);
        this.task = task;
        this.coverage = coverage;
        for (int i = 0; i < workerThreads; i++) {
            workers.add(Thread.ofPlatform().name("capture-worker-" + i).start(this::work));
        }
    }

    /**
     * Queues an item, blocking while the queue is full. Must not be called once
     * {@link #close} has started.
     *
     * @throws IllegalStateException if the pipeline is closed
     * @throws InterruptedException  if interrupted while waiting; the item is not queued
     */
    public void submit(T item) throws InterruptedException {
        if (closed) {
            throw new IllegalStateException("pipeline closed");
        }
        queue.put(new Work<>(item, false));
    }

    /**
     * Runs the items already queued, then stops the workers and waits for them. If the
     * calling thread is interrupted while waiting, the workers are interrupted, the items
     * still queued are dropped, and the interrupt status is kept.
     */
    @Override
    public void close() {
        closed = true;
        try {
            for (int i = 0; i < workers.size(); i++) {
                queue.put(new Work<>(null, true));
            }
            for (Thread worker : workers) {
                worker.join();
            }
        } catch (InterruptedException e) {
            workers.forEach(Thread::interrupt);
            Thread.currentThread().interrupt();
        }
    }

    private void work() {
        while (true) {
            final Work<T> work;
            try {
                work = queue.take();
            } catch (InterruptedException e) {
                return;
            }
            if (work.stop()) {
                return;
            }
            try {
                task.accept(work.item());
            } catch (RuntimeException e) {
                coverage.increment(CoverageMetric.CAPTURE_FAILURE);
                LOG.log(System.Logger.Level.WARNING, "processing a capture failed: {0}", e.getClass().getName());
            }
        }
    }
}
