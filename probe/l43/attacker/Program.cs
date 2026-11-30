foreach (var f in new[] { @"C:\Users\Public\l43-squat.txt" }) { try { File.Delete(f); } catch { } }
string queue = args.Length > 0 ? args[0] : "l43queue";
string? ownUrl = args.Length > 1 ? args[1] : null;
RawSquat.Run(queue, ownUrl);
