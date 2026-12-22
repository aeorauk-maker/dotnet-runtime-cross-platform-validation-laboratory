#nullable enable
namespace System { internal static partial class SR {
 internal static string Format(string f, params object?[] a) => string.Format(f, a);
 internal static string Format(System.IFormatProvider? c, string f, params object?[] a) => string.Format(c, f, a);
 internal static string BufferSizeTooLarge => @"The specified buffer size is too large. FileSystemWatcher cannot allocate {0} bytes for the internal buffer.";
 internal static string FSW_IOError => @"Error reading the {0} directory.";
 internal static string FSW_BufferOverflow => @"Too many changes at once in directory:{0}.";
 internal static string FSW_WatchedDirectoryDeletedOrMoved => @"The directory being watched '{0}' was deleted or moved.";
 internal static string InvalidDirName => @"The directory name {0} is invalid.";
 internal static string InvalidDirName_NotExists => @"The directory name '{0}' does not exist.";
 internal static string InvalidEnumArgument => @"The value of argument '{0}' ({1}) is invalid for Enum type '{2}'.";
 internal static string IO_FileExists_Name => @"The file '{0}' already exists.";
 internal static string ArgumentOutOfRange_FileLengthTooBig => @"Specified file length was too large for the file system.";
 internal static string IO_PathTooLong => @"The specified file name or path is too long, or a component of the specified path is too long.";
 internal static string IO_PathNotFound_NoPathName => @"Could not find a part of the path.";
 internal static string IO_PathNotFound_Path => @"Could not find a part of the path '{0}'.";
 internal static string IO_FileNotFound => @"Unable to find the specified file.";
 internal static string IO_FileNotFound_FileName => @"Could not find file '{0}'.";
 internal static string UnauthorizedAccess_IODenied_NoPathName => @"Access to the path is denied.";
 internal static string UnauthorizedAccess_IODenied_Path => @"Access to the path '{0}' is denied.";
 internal static string IO_SharingViolation_File => @"The process cannot access the file '{0}' because it is being used by another process.";
 internal static string IO_SharingViolation_NoFileName => @"The process cannot access the file because it is being used by another process.";
 internal static string EventStream_FailedToStart => @"Failed to start the EventStream";
 internal static string Argument_InvalidPathChars => @"Illegal characters in path '{0}'.";
 internal static string IOException_INotifyInstanceSystemLimitExceeded => @"The system limit on the number of inotify instances has been reached.";
 internal static string IOException_INotifyInstanceUserLimitExceeded_Value => @"The configured user limit ({0}) on the number of inotify instances has been reached, or the per-process limit on the number of open file descriptors has been reached.";
 internal static string IOException_INotifyWatchesUserLimitExceeded_Value => @"The configured user limit ({0}) on the number of inotify watches has been reached, or the operating system failed to allocate a required resource.";
 internal static string IOException_INotifyInstanceUserLimitExceeded => @"The configured user limit on the number of inotify instances has been reached, or the per-process limit on the number of open file descriptors has been reached.";
 internal static string IOException_INotifyWatchesUserLimitExceeded => @"The configured user limit on the number of inotify watches has been reached, or the operating system failed to allocate a required resource.";
 internal static string IO_PathTooLong_Path => @"The path '{0}' is too long, or a component of the specified path is too long.";
 internal static string FileSystemWatcher_PlatformNotSupported => @"System.IO.FileSystem.Watcher is not supported on this platform.";
} }