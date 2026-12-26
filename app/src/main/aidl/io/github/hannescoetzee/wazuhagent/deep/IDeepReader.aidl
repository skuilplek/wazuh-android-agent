package io.github.hannescoetzee.wazuhagent.deep;

/** Runs in a process that Shizuku starts as the Android shell or root. It takes no command from the caller. */
interface IDeepReader {
    /** Shizuku's reserved call for ending the process. */
    void destroy() = 16777114;

    /** Writes the output of the fixed read command and closes the pipe. */
    void read(in ParcelFileDescriptor output) = 1;
}
