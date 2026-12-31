using System.Windows;
using BmsWache.Core.Intervention;

namespace BmsWache.App.Intervention;

/// <summary>
/// Shows the decision dialog on a dedicated STA thread, because the watch loop
/// runs on a thread pool thread where WPF cannot create windows.
/// </summary>
public sealed class DialogInterventionHandler : IInterventionHandler
{
    public Task<InterventionDecision> AskAsync(InterventionRequest request, CancellationToken cancellationToken)
    {
        var completion = new TaskCompletionSource<InterventionDecision>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        var thread = new Thread(() =>
        {
            try
            {
                var window = new InterventionWindow(request);
                window.ShowDialog();
                completion.TrySetResult(window.Decision);
            }
            catch (Exception exception)
            {
                completion.TrySetException(exception);
            }
        });

        thread.SetApartmentState(ApartmentState.STA);
        thread.IsBackground = true;
        thread.Start();

        using (cancellationToken.Register(() => completion.TrySetResult(InterventionDecision.Terminate)))
        {
            return completion.Task;
        }
    }
}
