foreach (var f in new[] { @"C:\Users\Public\l43-squat.txt" }) { try { File.Delete(f); } catch { } }
string mode = args.Length > 0 ? args[0] : "squat";
string queue = args.Length > 1 ? args[1] : "l43queue";
string? ownUrl = args.Length > 2 ? args[2] : null;
RawSquat.Run(queue, mode, ownUrl);
