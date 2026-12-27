package io.github.atomosink.riskdetector;

final class KsuProbeState {

    static volatile int selinuxResult = -1;
    static volatile long preloadElapsedMs = 0;

    private KsuProbeState() {
    }
}
