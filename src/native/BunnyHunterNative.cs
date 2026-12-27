// BunnyHunter (DFIR Toolkit) - Componente nativo de solo lectura.
// Se compila en memoria con Add-Type (C# 5, .NET Framework 4.x) desde src\core\Native.ps1, que antes
// comprueba que su SHA-256 coincide con la linea base calculada al arrancar.
// Nada de este archivo escribe en el sistema analizado: solo abre en lectura procesos, archivos,
// el diario USN y el volumen. La unica escritura posible es la del flujo de salida que se le pasa
// (copia de recuperacion), que siempre apunta a la carpeta de la sesion o a la que elija el analista.
// Mantener en ASCII de 7 bits.

using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace BunnyHunter.Native
{
    internal static class Api
    {
        internal const uint GENERIC_READ = 0x80000000;
        internal const uint FILE_READ_ATTRIBUTES = 0x80;
        internal const uint FILE_SHARE_ALL = 0x7;
        internal const uint OPEN_EXISTING = 3;
        internal const uint FILE_FLAG_BACKUP_SEMANTICS = 0x02000000;
        internal const uint FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000;
        internal const uint FILE_FLAG_SEQUENTIAL_SCAN = 0x08000000;

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        internal static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disposition, uint flags, IntPtr template);

        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern bool ReadFile(SafeFileHandle h, byte[] buffer, int toRead, out int read, IntPtr overlapped);

        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern bool SetFilePointerEx(SafeFileHandle h, long distance, out long newPosition, uint method);

        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern bool DeviceIoControl(SafeFileHandle h, uint code, byte[] inBuf, int inSize, byte[] outBuf, int outSize, out int returned, IntPtr overlapped);

        [StructLayout(LayoutKind.Sequential, Pack = 4)]
        internal struct BY_HANDLE_FILE_INFORMATION
        {
            public uint FileAttributes;
            public long CreationTime;
            public long LastAccessTime;
            public long LastWriteTime;
            public uint VolumeSerialNumber;
            public uint FileSizeHigh;
            public uint FileSizeLow;
            public uint NumberOfLinks;
            public uint FileIndexHigh;
            public uint FileIndexLow;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern bool GetFileInformationByHandle(SafeFileHandle h, out BY_HANDLE_FILE_INFORMATION info);

        [StructLayout(LayoutKind.Explicit)]
        internal struct FILE_ID_DESCRIPTOR
        {
            [FieldOffset(0)] public uint dwSize;
            [FieldOffset(4)] public int Type;
            [FieldOffset(8)] public long FileId;
            [FieldOffset(16)] public long Pad;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern SafeFileHandle OpenFileById(SafeFileHandle hint, ref FILE_ID_DESCRIPTOR id, uint access, uint share, IntPtr sa, uint flags);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        internal static extern uint GetFinalPathNameByHandleW(SafeFileHandle h, StringBuilder path, uint length, uint flags);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        internal static extern uint GetFileAttributesW(string name);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        internal static extern uint QueryDosDeviceW(string device, StringBuilder target, int max);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        internal struct WIN32_FIND_STREAM_DATA
        {
            public long StreamSize;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 296)]
            public string cStreamName;
        }

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        internal static extern IntPtr FindFirstStreamW(string fileName, int infoLevel, out WIN32_FIND_STREAM_DATA data, uint flags);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        internal static extern bool FindNextStreamW(IntPtr h, out WIN32_FIND_STREAM_DATA data);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode, Pack = 4)]
        internal struct WIN32_FIND_DATA
        {
            public uint dwFileAttributes;
            public long ftCreationTime;
            public long ftLastAccessTime;
            public long ftLastWriteTime;
            public uint nFileSizeHigh;
            public uint nFileSizeLow;
            public uint dwReserved0;
            public uint dwReserved1;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
            public string cFileName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)]
            public string cAlternateFileName;
        }

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        internal static extern IntPtr FindFirstFileExW(string fileName, int infoLevel, out WIN32_FIND_DATA data, int searchOp, IntPtr filter, int flags);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        internal static extern bool FindNextFileW(IntPtr h, out WIN32_FIND_DATA data);

        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern bool FindClose(IntPtr h);

        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern bool CloseHandle(IntPtr h);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        internal static extern bool QueryFullProcessImageNameW(IntPtr h, int flags, StringBuilder name, ref int size);

        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern bool GetExitCodeProcess(IntPtr h, out uint code);

        [DllImport("psapi.dll", SetLastError = true)]
        internal static extern bool EnumDeviceDrivers([Out] IntPtr[] imageBase, uint cb, out uint needed);

        [DllImport("psapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        internal static extern uint GetDeviceDriverFileNameW(IntPtr imageBase, StringBuilder name, uint size);

        [DllImport("psapi.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        internal static extern uint GetDeviceDriverBaseNameW(IntPtr imageBase, StringBuilder name, uint size);

        [DllImport("ntdll.dll")]
        internal static extern int RtlDecompressBuffer(ushort format, byte[] uncompressed, int uncompressedSize, byte[] compressed, int compressedSize, out int finalSize);

        [StructLayout(LayoutKind.Sequential)]
        internal struct LUID { public uint Low; public int High; }

        [StructLayout(LayoutKind.Sequential)]
        internal struct TOKEN_PRIVILEGES_ONE { public uint Count; public LUID Luid; public uint Attributes; }

        [DllImport("advapi32.dll", SetLastError = true)]
        internal static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        internal static extern bool LookupPrivilegeValueW(string system, string name, out LUID luid);

        [DllImport("advapi32.dll", SetLastError = true)]
        internal static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref TOKEN_PRIVILEGES_ONE state, uint len, IntPtr prev, IntPtr retLen);

        [DllImport("kernel32.dll")]
        internal static extern IntPtr GetCurrentProcess();

        internal static readonly IntPtr InvalidHandle = new IntPtr(-1);
    }

    // ------------------------------------------------------------------ rutas y archivos

    public static class PathTools
    {
        // Prefijo \\?\ para que Windows no normalice el nombre (puntos y espacios finales, nombres reservados, rutas largas)
        public static string ToExtended(string path)
        {
            if (string.IsNullOrEmpty(path)) return path;
            if (path.StartsWith(@"\\?\") || path.StartsWith(@"\\.\")) return path;
            if (path.StartsWith(@"\\")) return @"\\?\UNC\" + path.Substring(2);
            return @"\\?\" + path;
        }

        public static string FromExtended(string path)
        {
            if (string.IsNullOrEmpty(path)) return path;
            if (path.StartsWith(@"\\?\UNC\")) return @"\\" + path.Substring(8);
            if (path.StartsWith(@"\\?\")) return path.Substring(4);
            return path;
        }

        public static bool Exists(string path)
        {
            return Api.GetFileAttributesW(ToExtended(path)) != 0xFFFFFFFF;
        }

        public static int LastExistsError(string path)
        {
            if (Api.GetFileAttributesW(ToExtended(path)) != 0xFFFFFFFF) return 0;
            return Marshal.GetLastWin32Error();
        }

        // \Device\HarddiskVolume3 -> C:
        public static Dictionary<string, string> DeviceToDriveMap()
        {
            var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var d in DriveInfo.GetDrives())
            {
                string letter = d.Name.Substring(0, 2);
                var sb = new StringBuilder(1024);
                if (Api.QueryDosDeviceW(letter, sb, sb.Capacity) != 0)
                {
                    string dev = sb.ToString();
                    if (!map.ContainsKey(dev)) map[dev] = letter;
                }
            }
            return map;
        }

        public static FileStream OpenRead(string path, bool backupSemantics)
        {
            uint flags = Api.FILE_FLAG_SEQUENTIAL_SCAN | (backupSemantics ? Api.FILE_FLAG_BACKUP_SEMANTICS : 0);
            SafeFileHandle h = Api.CreateFileW(ToExtended(path), Api.GENERIC_READ, Api.FILE_SHARE_ALL, IntPtr.Zero, Api.OPEN_EXISTING, flags, IntPtr.Zero);
            if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error(), "No se pudo abrir en lectura: " + path);
            return new FileStream(h, FileAccess.Read, 1 << 16);
        }

        public static byte[] ReadHead(string path, int max, bool backupSemantics)
        {
            using (var fs = OpenRead(path, backupSemantics))
            {
                var buf = new byte[max];
                int total = 0;
                while (total < max)
                {
                    int n = fs.Read(buf, total, max - total);
                    if (n <= 0) break;
                    total += n;
                }
                if (total == max) return buf;
                var cut = new byte[total];
                Array.Copy(buf, cut, total);
                return cut;
            }
        }

        // Numero de registro MFT (48 bits bajos de FileIndex) sin necesitar acceso a los datos del archivo
        public static long GetFileRecordNumber(string path, out uint volumeSerial)
        {
            volumeSerial = 0;
            SafeFileHandle h = Api.CreateFileW(ToExtended(path), Api.FILE_READ_ATTRIBUTES, Api.FILE_SHARE_ALL, IntPtr.Zero, Api.OPEN_EXISTING, Api.FILE_FLAG_BACKUP_SEMANTICS | Api.FILE_FLAG_OPEN_REPARSE_POINT, IntPtr.Zero);
            if (h.IsInvalid) return -1;
            using (h)
            {
                Api.BY_HANDLE_FILE_INFORMATION info;
                if (!Api.GetFileInformationByHandle(h, out info)) return -1;
                volumeSerial = info.VolumeSerialNumber;
                ulong idx = ((ulong)info.FileIndexHigh << 32) | info.FileIndexLow;
                return (long)(idx & 0x0000FFFFFFFFFFFFUL);
            }
        }

        // Ruta final tras seguir enlaces y uniones (no se usa para abrir datos, solo atributos)
        public static string ResolveFinalPath(string path)
        {
            SafeFileHandle h = Api.CreateFileW(ToExtended(path), Api.FILE_READ_ATTRIBUTES, Api.FILE_SHARE_ALL, IntPtr.Zero, Api.OPEN_EXISTING, Api.FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero);
            if (h.IsInvalid) return null;
            using (h)
            {
                var sb = new StringBuilder(2048);
                uint n = Api.GetFinalPathNameByHandleW(h, sb, (uint)sb.Capacity, 0);
                if (n == 0 || n >= sb.Capacity) return null;
                return FromExtended(sb.ToString());
            }
        }

        public static bool EnableBackupPrivilege()
        {
            IntPtr token;
            if (!Api.OpenProcessToken(Api.GetCurrentProcess(), 0x0020 | 0x0008, out token)) return false;
            try
            {
                Api.LUID luid;
                if (!Api.LookupPrivilegeValueW(null, "SeBackupPrivilege", out luid)) return false;
                var tp = new Api.TOKEN_PRIVILEGES_ONE { Count = 1, Luid = luid, Attributes = 0x2 };
                if (!Api.AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero)) return false;
                return Marshal.GetLastWin32Error() == 0;
            }
            finally { Api.CloseHandle(token); }
        }
    }

    public sealed class StreamInfo
    {
        public string Name;
        public long Size;
    }

    public static class Streams
    {
        // Flujos de datos de un archivo o carpeta. El flujo principal (::$DATA) no se devuelve.
        public static List<StreamInfo> List(string path)
        {
            var res = new List<StreamInfo>();
            Api.WIN32_FIND_STREAM_DATA d;
            IntPtr h = Api.FindFirstStreamW(PathTools.ToExtended(path), 0, out d, 0);
            if (h == Api.InvalidHandle)
            {
                int e = Marshal.GetLastWin32Error();
                if (e == 38) return res;
                throw new Win32Exception(e, "No se pudieron listar los flujos de " + path);
            }
            try
            {
                do
                {
                    string n = d.cStreamName ?? "";
                    if (n != "::$DATA")
                    {
                        if (n.EndsWith(":$DATA")) n = n.Substring(0, n.Length - 6);
                        if (n.StartsWith(":")) n = n.Substring(1);
                        res.Add(new StreamInfo { Name = n, Size = d.StreamSize });
                    }
                } while (Api.FindNextStreamW(h, out d));
            }
            finally { Api.FindClose(h); }
            return res;
        }
    }

    // ------------------------------------------------------------------ recorrido de carpetas sin normalizar nombres

    public sealed class WalkEntry
    {
        public string FullPath;
        public string Name;
        public string ParentPath;
        public uint Attributes;
        public bool IsDirectory;
        public bool IsReparsePoint;
        public uint ReparseTag;
        public long Size;
        public DateTime CreationUtc;
        public DateTime LastWriteUtc;
        public int Depth;
        public List<StreamInfo> Streams;
        public string StreamError;
        public byte[] Head;
        public string HeadError;
        public bool CloudPlaceholder;
    }

    public sealed class WalkFailure
    {
        public string Path;
        public int Win32Error;
        public string Message;
    }

    public sealed class WalkResult
    {
        public List<WalkEntry> Entries = new List<WalkEntry>();
        public List<WalkFailure> Failures = new List<WalkFailure>();
        public bool Truncated;
        public string TruncatedReason;
        public int DirectoriesVisited;
    }

    public static class DirectoryWalker
    {
        const uint ATTR_DIRECTORY = 0x10;
        const uint ATTR_REPARSE = 0x400;
        const uint ATTR_OFFLINE = 0x1000;
        const uint ATTR_RECALL_ON_OPEN = 0x40000;
        const uint ATTR_RECALL_ON_DATA = 0x400000;

        // Recorre sin seguir puntos de reanalisis (evita bucles y redirecciones). Lo que no se puede abrir
        // se devuelve en Failures: es un punto ciego, nunca una carpeta limpia.
        public static WalkResult Walk(string root, int maxDepth, int maxEntries, int timeBudgetMs, bool withStreams, int headBytes, long headMaxFileSize)
        {
            var result = new WalkResult();
            var watch = System.Diagnostics.Stopwatch.StartNew();
            var stack = new Stack<KeyValuePair<string, int>>();
            stack.Push(new KeyValuePair<string, int>(PathTools.FromExtended(root).TrimEnd('\\'), 0));
            while (stack.Count > 0)
            {
                if (watch.ElapsedMilliseconds > timeBudgetMs) { result.Truncated = true; result.TruncatedReason = "tiempo"; break; }
                if (result.Entries.Count >= maxEntries) { result.Truncated = true; result.TruncatedReason = "elementos"; break; }
                var cur = stack.Pop();
                result.DirectoriesVisited++;
                Api.WIN32_FIND_DATA fd;
                IntPtr h = Api.FindFirstFileExW(PathTools.ToExtended(cur.Key + @"\*"), 1, out fd, 0, IntPtr.Zero, 2);
                if (h == Api.InvalidHandle)
                {
                    int e = Marshal.GetLastWin32Error();
                    if (e != 2 && e != 18) result.Failures.Add(new WalkFailure { Path = cur.Key, Win32Error = e, Message = new Win32Exception(e).Message });
                    continue;
                }
                try
                {
                    do
                    {
                        string name = fd.cFileName;
                        if (name == "." || name == "..") continue;
                        var we = new WalkEntry();
                        we.Name = name;
                        we.ParentPath = cur.Key;
                        we.FullPath = cur.Key + "\\" + name;
                        we.Attributes = fd.dwFileAttributes;
                        we.IsDirectory = (fd.dwFileAttributes & ATTR_DIRECTORY) != 0;
                        we.IsReparsePoint = (fd.dwFileAttributes & ATTR_REPARSE) != 0;
                        we.ReparseTag = we.IsReparsePoint ? fd.dwReserved0 : 0;
                        we.Size = ((long)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
                        we.CreationUtc = SafeFileTime(fd.ftCreationTime);
                        we.LastWriteUtc = SafeFileTime(fd.ftLastWriteTime);
                        we.Depth = cur.Value + 1;
                        we.CloudPlaceholder = (fd.dwFileAttributes & (ATTR_OFFLINE | ATTR_RECALL_ON_OPEN | ATTR_RECALL_ON_DATA)) != 0;
                        if (withStreams && !we.CloudPlaceholder)
                        {
                            try { we.Streams = Streams.List(we.FullPath); }
                            catch (Exception ex) { we.StreamError = ex.Message; }
                        }
                        if (headBytes > 0 && !we.IsDirectory && !we.CloudPlaceholder && !we.IsReparsePoint && we.Size > 0 && we.Size <= headMaxFileSize)
                        {
                            try { we.Head = PathTools.ReadHead(we.FullPath, headBytes, false); }
                            catch (Exception ex) { we.HeadError = ex.Message; }
                        }
                        result.Entries.Add(we);
                        if (we.IsDirectory && !we.IsReparsePoint && we.Depth < maxDepth) stack.Push(new KeyValuePair<string, int>(we.FullPath, we.Depth));
                        if (result.Entries.Count >= maxEntries) break;
                    } while (Api.FindNextFileW(h, out fd));
                }
                finally { Api.FindClose(h); }
            }
            return result;
        }

        static DateTime SafeFileTime(long ft)
        {
            try { return ft <= 0 ? DateTime.MinValue : DateTime.FromFileTimeUtc(ft); }
            catch { return DateTime.MinValue; }
        }
    }

    // ------------------------------------------------------------------ procesos y controladores

    public sealed class PidProbe
    {
        public int Pid;
        public bool Opened;
        public int Win32Error;
        public bool Terminated;
        public string ImagePath;
    }

    public static class ProcessProbe
    {
        // Abre cada PID posible en lugar de pedir la lista al sistema: un rootkit de usuario que filtra la
        // enumeracion no suele filtrar OpenProcess. Acceso denegado (5) tambien prueba que el PID existe.
        public static List<PidProbe> Scan(int maxPid)
        {
            var list = new List<PidProbe>();
            for (int pid = 8; pid <= maxPid; pid += 4)
            {
                IntPtr h = Api.OpenProcess(0x1000, false, pid);
                int err = Marshal.GetLastWin32Error();
                if (h != IntPtr.Zero)
                {
                    var r = new PidProbe { Pid = pid, Opened = true };
                    try
                    {
                        uint code;
                        if (Api.GetExitCodeProcess(h, out code) && code != 259) r.Terminated = true;
                        var sb = new StringBuilder(1024);
                        int size = sb.Capacity;
                        if (Api.QueryFullProcessImageNameW(h, 0, sb, ref size)) r.ImagePath = sb.ToString(0, size);
                    }
                    finally { Api.CloseHandle(h); }
                    list.Add(r);
                }
                else if (err == 5)
                {
                    list.Add(new PidProbe { Pid = pid, Opened = false, Win32Error = err });
                }
            }
            return list;
        }

        public static PidProbe Probe(int pid)
        {
            IntPtr h = Api.OpenProcess(0x1000, false, pid);
            int err = Marshal.GetLastWin32Error();
            if (h == IntPtr.Zero) return err == 5 ? new PidProbe { Pid = pid, Opened = false, Win32Error = 5 } : null;
            var r = new PidProbe { Pid = pid, Opened = true };
            try
            {
                uint code;
                if (Api.GetExitCodeProcess(h, out code) && code != 259) r.Terminated = true;
                var sb = new StringBuilder(1024);
                int size = sb.Capacity;
                if (Api.QueryFullProcessImageNameW(h, 0, sb, ref size)) r.ImagePath = sb.ToString(0, size);
            }
            finally { Api.CloseHandle(h); }
            return r;
        }
    }

    public sealed class KernelModule
    {
        public string BaseAddress;
        public string RawPath;
        public string BaseName;
    }

    public static class DriverProbe
    {
        // Modulos cargados en el nucleo segun el propio nucleo. Sin elevacion Windows devuelve direcciones a cero.
        public static List<KernelModule> Enumerate()
        {
            uint needed;
            var probe = new IntPtr[1];
            Api.EnumDeviceDrivers(probe, (uint)IntPtr.Size, out needed);
            int count = (int)(needed / (uint)IntPtr.Size) + 32;
            var addrs = new IntPtr[count];
            if (!Api.EnumDeviceDrivers(addrs, (uint)(count * IntPtr.Size), out needed)) throw new Win32Exception(Marshal.GetLastWin32Error());
            int n = Math.Min(count, (int)(needed / (uint)IntPtr.Size));
            var list = new List<KernelModule>();
            int zero = 0;
            for (int i = 0; i < n; i++)
            {
                if (addrs[i] == IntPtr.Zero) { zero++; continue; }
                var sb = new StringBuilder(1024);
                var sbBase = new StringBuilder(260);
                Api.GetDeviceDriverFileNameW(addrs[i], sb, (uint)sb.Capacity);
                Api.GetDeviceDriverBaseNameW(addrs[i], sbBase, (uint)sbBase.Capacity);
                list.Add(new KernelModule { BaseAddress = "0x" + addrs[i].ToInt64().ToString("X"), RawPath = sb.ToString(), BaseName = sbBase.ToString() });
            }
            if (list.Count == 0 && zero > 0) throw new UnauthorizedAccessException("Windows oculta las direcciones de los controladores cargados: se requiere Administrador.");
            return list;
        }
    }

    // ------------------------------------------------------------------ diario USN (solo lectura)

    public sealed class UsnJournalInfo
    {
        public ulong JournalId;
        public DateTime CreatedUtc;
        public long FirstUsn;
        public long NextUsn;
        public long LowestValidUsn;
        public ulong MaximumSize;
    }

    public sealed class UsnRecordInfo
    {
        public ulong FileRef;
        public ulong ParentRef;
        public DateTime TimestampUtc;
        public uint Reason;
        public uint Attributes;
        public string FileName;
        public string ParentPath;
    }

    public static class UsnJournal
    {
        const uint FSCTL_QUERY_USN_JOURNAL = 0x000900F4;
        const uint FSCTL_READ_USN_JOURNAL = 0x000900BB;

        public static SafeFileHandle OpenVolume(char drive)
        {
            SafeFileHandle h = Api.CreateFileW(@"\\.\" + drive + ":", Api.GENERIC_READ, Api.FILE_SHARE_ALL, IntPtr.Zero, Api.OPEN_EXISTING, 0, IntPtr.Zero);
            if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error(), "No se pudo abrir el volumen " + drive + ": en lectura");
            return h;
        }

        public static UsnJournalInfo Query(SafeFileHandle volume)
        {
            var o = new byte[80];
            int ret;
            if (!Api.DeviceIoControl(volume, FSCTL_QUERY_USN_JOURNAL, null, 0, o, o.Length, out ret, IntPtr.Zero)) throw new Win32Exception(Marshal.GetLastWin32Error(), "FSCTL_QUERY_USN_JOURNAL");
            var j = new UsnJournalInfo();
            j.JournalId = BitConverter.ToUInt64(o, 0);
            j.FirstUsn = BitConverter.ToInt64(o, 8);
            j.NextUsn = BitConverter.ToInt64(o, 16);
            j.LowestValidUsn = BitConverter.ToInt64(o, 24);
            j.MaximumSize = BitConverter.ToUInt64(o, 40);
            try { j.CreatedUtc = DateTime.FromFileTimeUtc((long)j.JournalId); } catch { j.CreatedUtc = DateTime.MinValue; }
            return j;
        }

        // Registros cuyo motivo coincide con reasonMask (0x200 = borrado). Se resuelve la carpeta padre por su id.
        public static List<UsnRecordInfo> Read(char drive, uint reasonMask, int maxRecords, int timeBudgetMs)
        {
            var list = new List<UsnRecordInfo>();
            var watch = System.Diagnostics.Stopwatch.StartNew();
            using (SafeFileHandle vol = OpenVolume(drive))
            {
                UsnJournalInfo j = Query(vol);
                var input = new byte[40];
                var output = new byte[1 << 17];
                long start = j.FirstUsn;
                while (list.Count < maxRecords && watch.ElapsedMilliseconds < timeBudgetMs)
                {
                    Array.Copy(BitConverter.GetBytes(start), 0, input, 0, 8);
                    Array.Copy(BitConverter.GetBytes(reasonMask), 0, input, 8, 4);
                    Array.Copy(BitConverter.GetBytes((uint)0), 0, input, 12, 4);
                    Array.Copy(BitConverter.GetBytes((ulong)0), 0, input, 16, 8);
                    Array.Copy(BitConverter.GetBytes((ulong)0), 0, input, 24, 8);
                    Array.Copy(BitConverter.GetBytes(j.JournalId), 0, input, 32, 8);
                    int ret;
                    if (!Api.DeviceIoControl(vol, FSCTL_READ_USN_JOURNAL, input, input.Length, output, output.Length, out ret, IntPtr.Zero))
                    {
                        int e = Marshal.GetLastWin32Error();
                        if (e == 38) break;
                        throw new Win32Exception(e, "FSCTL_READ_USN_JOURNAL");
                    }
                    if (ret <= 8) break;
                    long next = BitConverter.ToInt64(output, 0);
                    int off = 8;
                    while (off + 8 <= ret)
                    {
                        uint len = BitConverter.ToUInt32(output, off);
                        if (len == 0 || off + len > ret) break;
                        ushort major = BitConverter.ToUInt16(output, off + 4);
                        UsnRecordInfo r = null;
                        if (major == 2 && len >= 60)
                        {
                            r = new UsnRecordInfo();
                            r.FileRef = BitConverter.ToUInt64(output, off + 8);
                            r.ParentRef = BitConverter.ToUInt64(output, off + 16);
                            r.TimestampUtc = SafeTime(BitConverter.ToInt64(output, off + 32));
                            r.Reason = BitConverter.ToUInt32(output, off + 40);
                            r.Attributes = BitConverter.ToUInt32(output, off + 52);
                            int nl = BitConverter.ToUInt16(output, off + 56);
                            int no = BitConverter.ToUInt16(output, off + 58);
                            if (no + nl <= len) r.FileName = Encoding.Unicode.GetString(output, off + no, nl);
                        }
                        else if (major == 3 && len >= 76)
                        {
                            r = new UsnRecordInfo();
                            r.FileRef = BitConverter.ToUInt64(output, off + 8);
                            r.ParentRef = BitConverter.ToUInt64(output, off + 24);
                            r.TimestampUtc = SafeTime(BitConverter.ToInt64(output, off + 48));
                            r.Reason = BitConverter.ToUInt32(output, off + 56);
                            r.Attributes = BitConverter.ToUInt32(output, off + 68);
                            int nl = BitConverter.ToUInt16(output, off + 72);
                            int no = BitConverter.ToUInt16(output, off + 74);
                            if (no + nl <= len) r.FileName = Encoding.Unicode.GetString(output, off + no, nl);
                        }
                        if (r != null && (r.Reason & reasonMask) != 0)
                        {
                            list.Add(r);
                            if (list.Count >= maxRecords) break;
                        }
                        off += (int)len;
                    }
                    if (next <= start) break;
                    start = next;
                }
            }
            // Resolucion de la carpeta padre (puede no existir si tambien se borro)
            var cache = new Dictionary<ulong, string>();
            string rootPath = drive + @":\";
            SafeFileHandle hint = Api.CreateFileW(PathTools.ToExtended(rootPath), Api.FILE_READ_ATTRIBUTES, Api.FILE_SHARE_ALL, IntPtr.Zero, Api.OPEN_EXISTING, Api.FILE_FLAG_BACKUP_SEMANTICS, IntPtr.Zero);
            if (!hint.IsInvalid)
            {
                using (hint)
                {
                    foreach (var r in list)
                    {
                        string p;
                        if (!cache.TryGetValue(r.ParentRef, out p))
                        {
                            p = ResolveRef(hint, r.ParentRef);
                            cache[r.ParentRef] = p;
                        }
                        r.ParentPath = p;
                    }
                }
            }
            return list;
        }

        static string ResolveRef(SafeFileHandle hint, ulong fileRef)
        {
            var d = new Api.FILE_ID_DESCRIPTOR { dwSize = 24, Type = 0, FileId = (long)fileRef };
            SafeFileHandle h = Api.OpenFileById(hint, ref d, Api.FILE_READ_ATTRIBUTES, Api.FILE_SHARE_ALL, IntPtr.Zero, Api.FILE_FLAG_BACKUP_SEMANTICS);
            if (h.IsInvalid) return null;
            using (h)
            {
                var sb = new StringBuilder(2048);
                uint n = Api.GetFinalPathNameByHandleW(h, sb, (uint)sb.Capacity, 0);
                if (n == 0 || n >= sb.Capacity) return null;
                return PathTools.FromExtended(sb.ToString());
            }
        }

        static DateTime SafeTime(long ft)
        {
            try { return DateTime.FromFileTimeUtc(ft); } catch { return DateTime.MinValue; }
        }
    }

    // ------------------------------------------------------------------ lector NTFS en bruto (solo lectura)

    public sealed class NtfsFileName
    {
        public long ParentRecord;
        public string Name;
        public byte Namespace;
        public DateTime CreatedUtc;
        public DateTime ModifiedUtc;
        public DateTime MftModifiedUtc;
        public DateTime AccessedUtc;
        public long RealSize;
    }

    public sealed class NtfsStream
    {
        public string Name;
        public bool NonResident;
        public ushort Flags;
        public long DataSize;
        public long InitializedSize;
        public int CompressionUnit;
        internal byte[] Resident;
        internal List<NtfsRun> Runs = new List<NtfsRun>();
        public bool IsCompressed { get { return (Flags & 0x0001) != 0; } }
        public bool IsEncrypted { get { return (Flags & 0x4000) != 0; } }
        public bool IsSparse { get { return (Flags & 0x8000) != 0; } }
    }

    internal sealed class NtfsRun
    {
        public long Vcn;
        public long Lcn;
        public long Length;
    }

    public sealed class NtfsRecord
    {
        public long RecordNumber;
        public ushort Sequence;
        public bool InUse;
        public bool IsDirectory;
        public long BaseRecord;
        public List<NtfsFileName> Names = new List<NtfsFileName>();
        public List<NtfsStream> Streams = new List<NtfsStream>();
        public DateTime SiCreatedUtc;
        public DateTime SiModifiedUtc;
        public DateTime SiMftModifiedUtc;
        public DateTime SiAccessedUtc;
        public uint SiAttributes;
        public uint ReparseTag;
        public bool HasAttributeList;
        public List<string> Notes = new List<string>();
    }

    public sealed class NtfsNameMatch
    {
        public long RecordNumber;
        public long ParentRecord;
        public string Name;
        public bool InUse;
        public bool IsDirectory;
        public DateTime MftModifiedUtc;
    }

    public sealed class NtfsCopyResult
    {
        public long BytesWritten;
        public string Sha256;
        public bool Resident;
        public bool Compressed;
        public bool Encrypted;
        public bool Sparse;
        public bool DeletedRecord;
        public long TotalClusters;
        public long ReallocatedClusters;
        public List<string> Notes = new List<string>();
    }

    public sealed class NtfsReader : IDisposable
    {
        SafeFileHandle _vol;
        List<NtfsRun> _mftRuns;
        public char Drive;
        public int BytesPerSector;
        public int ClusterSize;
        public int RecordSize;
        public long MftDataSize;
        public long RecordCount;
        public long TotalClusters;
        const int FixupStride = 512;

        public NtfsReader(char drive)
        {
            Drive = char.ToUpperInvariant(drive);
            _vol = Api.CreateFileW(@"\\.\" + Drive + ":", Api.GENERIC_READ, Api.FILE_SHARE_ALL, IntPtr.Zero, Api.OPEN_EXISTING, 0, IntPtr.Zero);
            if (_vol.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error(), "No se pudo abrir el volumen " + Drive + ": en lectura (se requiere Administrador)");
            BytesPerSector = 4096;
            byte[] boot = ReadRaw(0, 4096);
            if (Encoding.ASCII.GetString(boot, 3, 8) != "NTFS    ") throw new InvalidDataException("El volumen " + Drive + ": no es NTFS");
            BytesPerSector = BitConverter.ToUInt16(boot, 0x0B);
            if (BytesPerSector < 512 || BytesPerSector > 4096) throw new InvalidDataException("Tamano de sector no valido: " + BytesPerSector);
            int spc = boot[0x0D];
            int sectorsPerCluster = spc <= 0x80 ? spc : (1 << (256 - spc));
            ClusterSize = BytesPerSector * sectorsPerCluster;
            TotalClusters = BitConverter.ToInt64(boot, 0x28) / sectorsPerCluster;
            long mftLcn = BitConverter.ToInt64(boot, 0x30);
            sbyte cpr = unchecked((sbyte)boot[0x40]);
            RecordSize = cpr > 0 ? cpr * ClusterSize : (1 << (-cpr));
            if (RecordSize < 512 || RecordSize > 65536) throw new InvalidDataException("Tamano de registro MFT no valido: " + RecordSize);

            byte[] rec0 = ReadRaw(mftLcn * ClusterSize, RecordSize);
            if (!ApplyFixups(rec0, 0, RecordSize)) throw new InvalidDataException("Registro 0 de la MFT danado");
            NtfsRecord mft = ParseRecord(rec0, 0, 0);
            NtfsStream data = FindStream(mft, "");
            if (data == null || !data.NonResident) throw new InvalidDataException("No se encontro el flujo $DATA de la MFT");
            _mftRuns = data.Runs;
            MftDataSize = data.DataSize;
            RecordCount = MftDataSize / RecordSize;
            if (mft.HasAttributeList)
            {
                // MFT muy fragmentada: el resto de extensiones esta en registros de extension
                NtfsRecord full = ReadRecord(0);
                NtfsStream fullData = FindStream(full, "");
                if (fullData != null && fullData.NonResident)
                {
                    _mftRuns = fullData.Runs;
                    MftDataSize = fullData.DataSize;
                    RecordCount = MftDataSize / RecordSize;
                }
            }
        }

        public void Dispose()
        {
            if (_vol != null) _vol.Dispose();
        }

        byte[] ReadRaw(long offset, int count)
        {
            int sector = BytesPerSector > 0 ? BytesPerSector : 4096;
            long aStart = offset - (offset % sector);
            long aEnd = offset + count;
            if (aEnd % sector != 0) aEnd += sector - (aEnd % sector);
            int aLen = (int)(aEnd - aStart);
            var buf = new byte[aLen];
            long newPos;
            if (!Api.SetFilePointerEx(_vol, aStart, out newPos, 0)) throw new Win32Exception(Marshal.GetLastWin32Error(), "Posicionamiento en el volumen");
            int total = 0;
            while (total < aLen)
            {
                byte[] tmp = total == 0 ? buf : new byte[aLen - total];
                int read;
                if (!Api.ReadFile(_vol, tmp, aLen - total, out read, IntPtr.Zero)) throw new Win32Exception(Marshal.GetLastWin32Error(), "Lectura del volumen");
                if (read <= 0) break;
                if (total > 0) Array.Copy(tmp, 0, buf, total, read);
                total += read;
            }
            if (total < (int)(offset - aStart) + count) throw new EndOfStreamException("Lectura corta del volumen");
            if (aStart == offset && aLen == count) return buf;
            var res = new byte[count];
            Array.Copy(buf, (int)(offset - aStart), res, 0, count);
            return res;
        }

        static bool ApplyFixups(byte[] rec, int start, int size)
        {
            if (BitConverter.ToUInt32(rec, start) != 0x454C4946) return false;
            int usaOff = BitConverter.ToUInt16(rec, start + 4);
            int usaCount = BitConverter.ToUInt16(rec, start + 6);
            if (usaOff + usaCount * 2 > size || usaCount == 0) return false;
            ushort usn = BitConverter.ToUInt16(rec, start + usaOff);
            for (int i = 1; i < usaCount; i++)
            {
                int pos = start + i * FixupStride - 2;
                if (pos + 2 > start + size) break;
                if (BitConverter.ToUInt16(rec, pos) != usn) return false;
                rec[pos] = rec[start + usaOff + 2 * i];
                rec[pos + 1] = rec[start + usaOff + 2 * i + 1];
            }
            return true;
        }

        static DateTime Ft(byte[] b, int off)
        {
            try { long v = BitConverter.ToInt64(b, off); return v <= 0 ? DateTime.MinValue : DateTime.FromFileTimeUtc(v); }
            catch { return DateTime.MinValue; }
        }

        static List<NtfsRun> DecodeRuns(byte[] b, int pos, int end, long startVcn)
        {
            var runs = new List<NtfsRun>();
            long vcn = startVcn, lcn = 0;
            while (pos < end)
            {
                byte h = b[pos];
                if (h == 0) break;
                int lb = h & 0x0F, ob = h >> 4;
                pos++;
                if (lb == 0 || lb > 8 || ob > 8 || pos + lb + ob > end) throw new InvalidDataException("Lista de extensiones NTFS danada");
                long length = 0;
                for (int i = 0; i < lb; i++) length |= (long)b[pos + i] << (8 * i);
                pos += lb;
                if (ob == 0)
                {
                    runs.Add(new NtfsRun { Vcn = vcn, Lcn = -1, Length = length });
                }
                else
                {
                    long delta = 0;
                    for (int i = 0; i < ob; i++) delta |= (long)b[pos + i] << (8 * i);
                    if (ob < 8 && (b[pos + ob - 1] & 0x80) != 0) delta |= -1L << (8 * ob);
                    pos += ob;
                    lcn += delta;
                    runs.Add(new NtfsRun { Vcn = vcn, Lcn = lcn, Length = length });
                }
                vcn += length;
            }
            return runs;
        }

        // Analiza un registro ya corregido. recordNumber es el numero real de este registro.
        NtfsRecord ParseRecord(byte[] b, int start, long recordNumber)
        {
            var r = new NtfsRecord();
            r.RecordNumber = recordNumber;
            r.Sequence = BitConverter.ToUInt16(b, start + 0x10);
            ushort flags = BitConverter.ToUInt16(b, start + 0x16);
            r.InUse = (flags & 0x01) != 0;
            r.IsDirectory = (flags & 0x02) != 0;
            r.BaseRecord = (long)(BitConverter.ToUInt64(b, start + 0x20) & 0x0000FFFFFFFFFFFFUL);
            int off = start + BitConverter.ToUInt16(b, start + 0x14);
            int end = start + RecordSize;
            while (off + 16 <= end)
            {
                uint type = BitConverter.ToUInt32(b, off);
                if (type == 0xFFFFFFFF) break;
                int len = (int)BitConverter.ToUInt32(b, off + 4);
                if (len < 16 || off + len > end) break;
                bool nonRes = b[off + 8] != 0;
                int nameLen = b[off + 9];
                int nameOff = BitConverter.ToUInt16(b, off + 0x0A);
                ushort aflags = BitConverter.ToUInt16(b, off + 0x0C);
                string aname = nameLen > 0 && off + nameOff + nameLen * 2 <= end ? Encoding.Unicode.GetString(b, off + nameOff, nameLen * 2) : "";
                int vlen = 0, voff = 0;
                if (!nonRes)
                {
                    vlen = (int)BitConverter.ToUInt32(b, off + 0x10);
                    voff = off + BitConverter.ToUInt16(b, off + 0x14);
                    if (voff + vlen > end) { off += len; continue; }
                }
                if (type == 0x10 && !nonRes && vlen >= 0x24)
                {
                    r.SiCreatedUtc = Ft(b, voff);
                    r.SiModifiedUtc = Ft(b, voff + 8);
                    r.SiMftModifiedUtc = Ft(b, voff + 16);
                    r.SiAccessedUtc = Ft(b, voff + 24);
                    r.SiAttributes = BitConverter.ToUInt32(b, voff + 32);
                }
                else if (type == 0x20)
                {
                    r.HasAttributeList = true;
                }
                else if (type == 0x30 && !nonRes && vlen >= 0x42)
                {
                    var fn = new NtfsFileName();
                    fn.ParentRecord = (long)(BitConverter.ToUInt64(b, voff) & 0x0000FFFFFFFFFFFFUL);
                    fn.CreatedUtc = Ft(b, voff + 8);
                    fn.ModifiedUtc = Ft(b, voff + 16);
                    fn.MftModifiedUtc = Ft(b, voff + 24);
                    fn.AccessedUtc = Ft(b, voff + 32);
                    fn.RealSize = BitConverter.ToInt64(b, voff + 0x30);
                    int fnl = b[voff + 0x40];
                    fn.Namespace = b[voff + 0x41];
                    if (0x42 + fnl * 2 <= vlen) fn.Name = Encoding.Unicode.GetString(b, voff + 0x42, fnl * 2);
                    r.Names.Add(fn);
                }
                else if (type == 0x80)
                {
                    var s = new NtfsStream();
                    s.Name = aname;
                    s.NonResident = nonRes;
                    s.Flags = aflags;
                    if (!nonRes)
                    {
                        s.Resident = new byte[vlen];
                        Array.Copy(b, voff, s.Resident, 0, vlen);
                        s.DataSize = vlen;
                        s.InitializedSize = vlen;
                    }
                    else
                    {
                        long startVcn = BitConverter.ToInt64(b, off + 0x10);
                        int runOff = BitConverter.ToUInt16(b, off + 0x20);
                        s.CompressionUnit = BitConverter.ToUInt16(b, off + 0x22);
                        if (startVcn == 0)
                        {
                            s.DataSize = BitConverter.ToInt64(b, off + 0x30);
                            s.InitializedSize = BitConverter.ToInt64(b, off + 0x38);
                        }
                        else
                        {
                            s.DataSize = -1;
                            s.InitializedSize = -1;
                        }
                        s.Runs = DecodeRuns(b, off + runOff, off + len, startVcn);
                    }
                    r.Streams.Add(s);
                }
                else if (type == 0xC0 && !nonRes && vlen >= 4)
                {
                    r.ReparseTag = BitConverter.ToUInt32(b, voff);
                }
                off += len;
            }
            return r;
        }

        static NtfsStream FindStream(NtfsRecord r, string name)
        {
            foreach (var s in r.Streams) if (string.Equals(s.Name, name, StringComparison.OrdinalIgnoreCase) && (s.DataSize >= 0 || !s.NonResident)) return s;
            return null;
        }

        byte[] ReadStreamRange(List<NtfsRun> runs, long offset, int count)
        {
            var result = new byte[count];
            long pos = offset;
            int done = 0;
            while (done < count)
            {
                long vcn = pos / ClusterSize;
                int inCluster = (int)(pos % ClusterSize);
                NtfsRun run = null;
                foreach (var r in runs) if (vcn >= r.Vcn && vcn < r.Vcn + r.Length) { run = r; break; }
                if (run == null) throw new InvalidDataException("Desplazamiento fuera de las extensiones del flujo");
                long bytesAvail = (run.Vcn + run.Length - vcn) * ClusterSize - inCluster;
                int take = (int)Math.Min(count - done, Math.Min(bytesAvail, 8L << 20));
                if (run.Lcn >= 0)
                {
                    byte[] part = ReadRaw((run.Lcn + (vcn - run.Vcn)) * ClusterSize + inCluster, take);
                    Array.Copy(part, 0, result, done, take);
                }
                done += take;
                pos += take;
            }
            return result;
        }

        byte[] ReadRawRecord(long n)
        {
            if (n < 0 || (RecordCount > 0 && n >= RecordCount)) throw new ArgumentOutOfRangeException("n", "Registro MFT fuera de rango: " + n);
            byte[] rec = ReadStreamRange(_mftRuns, n * RecordSize, RecordSize);
            if (!ApplyFixups(rec, 0, RecordSize)) return null;
            return rec;
        }

        // Registro completo: integra los registros de extension (lista de atributos) en uno solo
        public NtfsRecord ReadRecord(long n)
        {
            byte[] rec = ReadRawRecord(n);
            if (rec == null) throw new InvalidDataException("Registro MFT " + n + " danado o sin firma FILE");
            NtfsRecord r = ParseRecord(rec, 0, n);
            if (r.HasAttributeList) MergeAttributeList(r, rec);
            MergeStreamPieces(r);
            return r;
        }

        void MergeAttributeList(NtfsRecord r, byte[] rec)
        {
            int off = BitConverter.ToUInt16(rec, 0x14);
            byte[] list = null;
            while (off + 16 <= RecordSize)
            {
                uint type = BitConverter.ToUInt32(rec, off);
                if (type == 0xFFFFFFFF) break;
                int len = (int)BitConverter.ToUInt32(rec, off + 4);
                if (len < 16 || off + len > RecordSize) break;
                if (type == 0x20)
                {
                    if (rec[off + 8] == 0)
                    {
                        int vlen = (int)BitConverter.ToUInt32(rec, off + 0x10);
                        int voff = off + BitConverter.ToUInt16(rec, off + 0x14);
                        list = new byte[vlen];
                        Array.Copy(rec, voff, list, 0, vlen);
                    }
                    else
                    {
                        long size = BitConverter.ToInt64(rec, off + 0x30);
                        int runOff = BitConverter.ToUInt16(rec, off + 0x20);
                        var runs = DecodeRuns(rec, off + runOff, off + len, 0);
                        if (size > 0 && size < (16 << 20)) list = ReadStreamRange(runs, 0, (int)size);
                    }
                    break;
                }
                off += len;
            }
            if (list == null) { r.Notes.Add("Lista de atributos no legible"); return; }
            var seen = new HashSet<long>();
            int p = 0;
            while (p + 0x1A <= list.Length)
            {
                uint type = BitConverter.ToUInt32(list, p);
                int elen = BitConverter.ToUInt16(list, p + 4);
                if (elen == 0) break;
                long seg = (long)(BitConverter.ToUInt64(list, p + 0x10) & 0x0000FFFFFFFFFFFFUL);
                if ((type == 0x80 || type == 0x30) && seg != r.RecordNumber && !seen.Contains(seg))
                {
                    seen.Add(seg);
                    byte[] ext = ReadRawRecord(seg);
                    if (ext == null) { r.Notes.Add("Registro de extension " + seg + " danado"); }
                    else
                    {
                        NtfsRecord er = ParseRecord(ext, 0, seg);
                        r.Names.AddRange(er.Names);
                        r.Streams.AddRange(er.Streams);
                    }
                }
                p += elen;
            }
        }

        // Une los trozos de un mismo flujo (distintos registros) en orden de VCN
        static void MergeStreamPieces(NtfsRecord r)
        {
            var byName = new Dictionary<string, List<NtfsStream>>(StringComparer.OrdinalIgnoreCase);
            foreach (var s in r.Streams)
            {
                List<NtfsStream> l;
                if (!byName.TryGetValue(s.Name, out l)) { l = new List<NtfsStream>(); byName[s.Name] = l; }
                l.Add(s);
            }
            var merged = new List<NtfsStream>();
            foreach (var kv in byName)
            {
                if (kv.Value.Count == 1) { merged.Add(kv.Value[0]); continue; }
                NtfsStream head = null;
                foreach (var s in kv.Value) if (s.DataSize >= 0) { head = s; break; }
                if (head == null) head = kv.Value[0];
                var all = new List<NtfsRun>();
                foreach (var s in kv.Value) all.AddRange(s.Runs);
                all.Sort(delegate (NtfsRun a, NtfsRun c) { return a.Vcn.CompareTo(c.Vcn); });
                head.Runs = all;
                merged.Add(head);
            }
            r.Streams = merged;
        }

        // Recorre toda la MFT una vez, por bloques. El delegado recibe (numero, buffer, inicio).
        delegate void RecordVisitor(long n, byte[] buf, int start);

        void ForEachRecord(RecordVisitor visit)
        {
            const int perChunk = 1024;
            for (long n = 0; n < RecordCount; n += perChunk)
            {
                int cnt = (int)Math.Min(perChunk, RecordCount - n);
                byte[] chunk;
                try { chunk = ReadStreamRange(_mftRuns, n * RecordSize, cnt * RecordSize); }
                catch { continue; }
                for (int i = 0; i < cnt; i++)
                {
                    int st = i * RecordSize;
                    if (!ApplyFixups(chunk, st, RecordSize)) continue;
                    visit(n + i, chunk, st);
                }
            }
        }

        // Registros cuyo nombre coincide con alguno de los pedidos (sin distinguir mayusculas)
        public List<NtfsNameMatch> ScanNames(string[] names, bool includeDeleted)
        {
            var wanted = new HashSet<string>(names, StringComparer.OrdinalIgnoreCase);
            var res = new List<NtfsNameMatch>();
            ForEachRecord(delegate (long n, byte[] buf, int st)
            {
                ushort flags = BitConverter.ToUInt16(buf, st + 0x16);
                bool inUse = (flags & 0x01) != 0;
                if (!inUse && !includeDeleted) return;
                NtfsRecord r = ParseRecord(buf, st, n);
                long owner = r.BaseRecord != 0 ? r.BaseRecord : n;
                foreach (var fn in r.Names)
                {
                    if (fn.Name == null || fn.Namespace == 2) continue;
                    if (!wanted.Contains(fn.Name)) continue;
                    res.Add(new NtfsNameMatch { RecordNumber = owner, ParentRecord = fn.ParentRecord, Name = fn.Name, InUse = inUse, IsDirectory = r.IsDirectory, MftModifiedUtc = r.SiMftModifiedUtc });
                }
            });
            return res;
        }

        // Hijos en uso de las carpetas indicadas, segun la MFT (no segun la API de Windows)
        public List<NtfsNameMatch> ScanChildren(long[] parentRecords)
        {
            var parents = new HashSet<long>(parentRecords);
            var res = new List<NtfsNameMatch>();
            ForEachRecord(delegate (long n, byte[] buf, int st)
            {
                ushort flags = BitConverter.ToUInt16(buf, st + 0x16);
                if ((flags & 0x01) == 0) return;
                NtfsRecord r = ParseRecord(buf, st, n);
                long owner = r.BaseRecord != 0 ? r.BaseRecord : n;
                foreach (var fn in r.Names)
                {
                    if (fn.Name == null || fn.Namespace == 2) continue;
                    if (!parents.Contains(fn.ParentRecord)) continue;
                    res.Add(new NtfsNameMatch { RecordNumber = owner, ParentRecord = fn.ParentRecord, Name = fn.Name, InUse = true, IsDirectory = r.IsDirectory, MftModifiedUtc = r.SiMftModifiedUtc });
                }
            });
            return res;
        }

        // Resuelve una ruta del volumen (sin letra) recorriendo nombres desde la raiz (registro 5)
        public NtfsNameMatch ResolvePath(string relativePath, bool includeDeleted)
        {
            string[] parts = relativePath.Trim('\\').Split(new[] { '\\' }, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length == 0) return null;
            List<NtfsNameMatch> matches = ScanNames(parts, includeDeleted);
            long current = 5;
            NtfsNameMatch found = null;
            for (int i = 0; i < parts.Length; i++)
            {
                bool last = i == parts.Length - 1;
                NtfsNameMatch best = null;
                foreach (var m in matches)
                {
                    if (m.ParentRecord != current) continue;
                    if (!string.Equals(m.Name, parts[i], StringComparison.OrdinalIgnoreCase)) continue;
                    if (!last && !m.IsDirectory) continue;
                    if (best == null) { best = m; continue; }
                    if (m.InUse && !best.InUse) { best = m; continue; }
                    if (m.InUse == best.InUse && m.MftModifiedUtc > best.MftModifiedUtc) best = m;
                }
                if (best == null) return null;
                current = best.RecordNumber;
                found = best;
            }
            return found;
        }

        bool[] ClusterAllocation(List<NtfsRun> bitmapRuns, long bitmapSize, long lcnStart, long count)
        {
            var res = new bool[count];
            long firstByte = lcnStart / 8;
            long lastByte = (lcnStart + count - 1) / 8;
            if (lastByte >= bitmapSize) lastByte = bitmapSize - 1;
            if (firstByte > lastByte) return res;
            byte[] bits = ReadStreamRange(bitmapRuns, firstByte, (int)(lastByte - firstByte + 1));
            for (long i = 0; i < count; i++)
            {
                long lcn = lcnStart + i;
                long bi = lcn / 8 - firstByte;
                if (bi < 0 || bi >= bits.Length) continue;
                res[i] = (bits[bi] & (1 << (int)(lcn % 8))) != 0;
            }
            return res;
        }

        // Copia el flujo pedido (\"\" = datos principales) al flujo de salida y calcula su SHA-256.
        public NtfsCopyResult CopyStream(long recordNumber, string streamName, Stream output, bool allowDeleted)
        {
            NtfsRecord r = ReadRecord(recordNumber);
            var res = new NtfsCopyResult();
            res.DeletedRecord = !r.InUse;
            if (!r.InUse && !allowDeleted) throw new InvalidOperationException("El registro MFT " + recordNumber + " esta libre (archivo borrado)");
            NtfsStream s = FindStream(r, streamName ?? "");
            if (s == null) throw new FileNotFoundException("El registro MFT " + recordNumber + " no tiene el flujo '" + streamName + "'");
            res.Compressed = s.IsCompressed;
            res.Encrypted = s.IsEncrypted;
            res.Sparse = s.IsSparse;
            if (s.IsEncrypted) res.Notes.Add("Archivo cifrado con EFS: se copia el contenido cifrado tal como esta en disco");
            if (r.ReparseTag == 0x80000017) res.Notes.Add("Archivo comprimido por WOF (compresion del sistema): la copia en bruto no contiene los datos descomprimidos");
            foreach (string note in r.Notes) res.Notes.Add(note);
            using (var sha = SHA256.Create())
            {
                if (!s.NonResident)
                {
                    res.Resident = true;
                    output.Write(s.Resident, 0, s.Resident.Length);
                    sha.TransformBlock(s.Resident, 0, s.Resident.Length, null, 0);
                    res.BytesWritten = s.Resident.Length;
                }
                else if (s.IsCompressed && s.CompressionUnit > 0)
                {
                    CopyCompressed(s, output, sha, res);
                }
                else
                {
                    long init = Math.Min(s.InitializedSize, s.DataSize);
                    long pos = 0;
                    const int chunk = 4 << 20;
                    while (pos < s.DataSize)
                    {
                        int take = (int)Math.Min(chunk, s.DataSize - pos);
                        byte[] part;
                        if (pos >= init) part = new byte[take];
                        else
                        {
                            int real = (int)Math.Min(take, init - pos);
                            part = ReadStreamRange(s.Runs, pos, real);
                            if (real < take) { var full = new byte[take]; Array.Copy(part, full, real); part = full; }
                        }
                        output.Write(part, 0, take);
                        sha.TransformBlock(part, 0, take, null, 0);
                        pos += take;
                        res.BytesWritten += take;
                    }
                }
                sha.TransformFinalBlock(new byte[0], 0, 0);
                res.Sha256 = BitConverter.ToString(sha.Hash).Replace("-", "");
            }
            if (res.DeletedRecord && s.NonResident)
            {
                // Registro libre: sus clusteres pueden estar ya reutilizados por otro archivo
                try
                {
                    NtfsRecord bm = ReadRecord(6);
                    NtfsStream bms = FindStream(bm, "");
                    if (bms != null && bms.NonResident)
                    {
                        foreach (var run in s.Runs)
                        {
                            if (run.Lcn < 0) continue;
                            long len = Math.Min(run.Length, 1L << 22);
                            bool[] alloc = ClusterAllocation(bms.Runs, bms.DataSize, run.Lcn, len);
                            res.TotalClusters += len;
                            foreach (bool a in alloc) if (a) res.ReallocatedClusters++;
                        }
                    }
                }
                catch (Exception ex) { res.Notes.Add("No se pudo comprobar el mapa de clusteres: " + ex.Message); }
            }
            return res;
        }

        void CopyCompressed(NtfsStream s, Stream output, SHA256 sha, NtfsCopyResult res)
        {
            int unitClusters = 1 << s.CompressionUnit;
            int unitBytes = unitClusters * ClusterSize;
            long units = (s.DataSize + unitBytes - 1) / unitBytes;
            long remaining = s.DataSize;
            for (long u = 0; u < units; u++)
            {
                long vStart = u * unitClusters;
                long realClusters = 0;
                foreach (var run in s.Runs)
                {
                    long a = Math.Max(run.Vcn, vStart), b = Math.Min(run.Vcn + run.Length, vStart + unitClusters);
                    if (b > a && run.Lcn >= 0) realClusters += b - a;
                }
                byte[] unit;
                if (realClusters == 0) unit = new byte[unitBytes];
                else
                {
                    byte[] raw = ReadStreamRange(s.Runs, vStart * ClusterSize, (int)(realClusters * ClusterSize));
                    if (realClusters >= unitClusters) unit = raw;
                    else
                    {
                        unit = new byte[unitBytes];
                        int final;
                        int st = Api.RtlDecompressBuffer(2, unit, unitBytes, raw, raw.Length, out final);
                        if (st != 0) { res.Notes.Add("Fallo al descomprimir la unidad " + u + " (NTSTATUS 0x" + st.ToString("X8") + "): se escribe en ceros"); unit = new byte[unitBytes]; }
                    }
                }
                int take = (int)Math.Min(unitBytes, remaining);
                output.Write(unit, 0, take);
                sha.TransformBlock(unit, 0, take, null, 0);
                res.BytesWritten += take;
                remaining -= take;
            }
        }
    }
}
