using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;

public sealed class NativeLabLog : IDisposable
{
    private readonly string directory;
    private readonly long segmentBytes;
    private readonly int segmentCount;
    private FileStream output;
    private int segment;
    public volatile bool Exhausted;

    public NativeLabLog(string directory, long segmentBytes, int segmentCount)
    {
        this.directory = directory;
        this.segmentBytes = segmentBytes;
        this.segmentCount = segmentCount;
    }

    public void Drain(Stream source)
    {
        byte[] buffer = new byte[8192];
        int length;
        while ((length = source.Read(buffer, 0, buffer.Length)) != 0)
        {
            lock (this)
            {
                int position = 0;
                while (position < length && !Exhausted)
                {
                    if (output == null)
                        output = new FileStream(Path.Combine(directory, (++segment) + ".log"),
                            FileMode.CreateNew, FileAccess.Write, FileShare.Read);
                    int count = (int)Math.Min(length - position, segmentBytes - output.Position);
                    output.Write(buffer, position, count);
                    position += count;
                    if (output.Position == segmentBytes)
                    {
                        output.Dispose();
                        output = null;
                        if (segment == segmentCount) Exhausted = true;
                    }
                }
                if (output != null) output.Flush();
            }
        }
    }

    public void Dispose()
    {
        lock (this) { if (output != null) output.Dispose(); }
    }
}

public sealed class NativeLabJob : IDisposable
{
    [StructLayout(LayoutKind.Sequential)]
    private struct BasicLimits
    {
        public long ProcessTime, JobTime;
        public uint Flags;
        public UIntPtr MinWorkingSet, MaxWorkingSet;
        public uint ActiveProcesses;
        public UIntPtr Affinity;
        public uint Priority, Scheduling;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ExtendedLimits
    {
        public BasicLimits Basic;
        public ulong ReadOps, WriteOps, OtherOps, ReadBytes, WriteBytes, OtherBytes;
        public UIntPtr ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateJobObject(IntPtr attributes, string name);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetInformationJobObject(IntPtr job, int type, ref ExtendedLimits value, uint length);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool IsProcessInJob(IntPtr process, IntPtr job, out bool member);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);

    private IntPtr handle;

    public NativeLabJob()
    {
        handle = CreateJobObject(IntPtr.Zero, null);
        if (handle == IntPtr.Zero) throw new Win32Exception();
        ExtendedLimits limits = new ExtendedLimits();
        limits.Basic.Flags = 0x2000; // Terminate owned processes if the supervisor loses its last handle.
        if (!SetInformationJobObject(handle, 9, ref limits, (uint)Marshal.SizeOf(typeof(ExtendedLimits))))
        {
            Win32Exception error = new Win32Exception();
            Dispose();
            throw error;
        }
    }

    public void Assign(Process process)
    {
        bool member;
        if (!AssignProcessToJobObject(handle, process.Handle) ||
            !IsProcessInJob(process.Handle, handle, out member) || !member)
            throw new Win32Exception();
    }

    public void Dispose()
    {
        if (handle != IntPtr.Zero) { CloseHandle(handle); handle = IntPtr.Zero; }
    }
}

public sealed class NativeLabSupervisor : IDisposable
{
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint GetConsoleProcessList(uint[] ids, uint count);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetConsoleCtrlHandler(IntPtr callback, bool add);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GenerateConsoleCtrlEvent(uint signal, uint group);

    private readonly NativeLabLog log;
    private readonly NativeLabJob job;
    private Task stdout, stderr;
    public Process Child { get; private set; }
    public bool LogFailed { get { return log.Exhausted || stdout.IsFaulted || stderr.IsFaulted; } }

    public NativeLabSupervisor(ProcessStartInfo settings, string logDirectory)
    {
        uint[] console = new uint[4];
        uint current = (uint)Process.GetCurrentProcess().Id;
        if (GetConsoleProcessList(console, (uint)console.Length) != 1 || console[0] != current)
            throw new InvalidOperationException("Use a dedicated foreground PowerShell console.");
        job = new NativeLabJob();
        log = new NativeLabLog(logDirectory, 5L * 1024 * 1024, 3);
        try
        {
            Child = Process.Start(settings);
            job.Assign(Child);
            stdout = Task.Factory.StartNew(() => log.Drain(Child.StandardOutput.BaseStream), TaskCreationOptions.LongRunning);
            stderr = Task.Factory.StartNew(() => log.Drain(Child.StandardError.BaseStream), TaskCreationOptions.LongRunning);
        }
        catch
        {
            // The retained Process handle refers only to the child created above.
            if (Child != null && !Child.HasExited) { Child.Kill(); Child.WaitForExit(5000); }
            job.Dispose();
            log.Dispose();
            throw;
        }
    }

    public string Stop()
    {
        if (Child.HasExited) return "already-exited";
        uint[] console = new uint[4];
        uint own = (uint)Process.GetCurrentProcess().Id;
        uint child = (uint)Child.Id;
        uint count = GetConsoleProcessList(console, (uint)console.Length);
        bool isolated = count == 2 &&
            ((console[0] == own && console[1] == child) || (console[0] == child && console[1] == own));
        if (isolated && SetConsoleCtrlHandler(IntPtr.Zero, true))
        {
            try
            {
                if (GenerateConsoleCtrlEvent(0, 0) && Child.WaitForExit(10000)) return "graceful";
            }
            finally { SetConsoleCtrlHandler(IntPtr.Zero, false); }
        }
        job.Dispose();
        if (!Child.WaitForExit(5000)) throw new InvalidOperationException("Owned child did not exit.");
        return "job-terminated";
    }

    public void Dispose()
    {
        try { Stop(); }
        finally
        {
            job.Dispose();
            try { Task.WaitAll(new[] { stdout, stderr }, 5000); }
            finally { log.Dispose(); Child.Dispose(); }
        }
    }
}
