using System.Windows;
using BmsWache.Core.Intervention;

namespace BmsWache.App.Intervention;

// WPF needs an STA thread for the dialog.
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
