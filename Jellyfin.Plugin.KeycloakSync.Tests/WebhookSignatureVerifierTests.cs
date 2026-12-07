using System.Text;
using Jellyfin.Plugin.KeycloakSync.Security;
using Xunit;

namespace Jellyfin.Plugin.KeycloakSync.Tests;

public sealed class WebhookSignatureVerifierTests
{
    // The exact vector of the Java SPI's WebhookSignerTest, so both sides are pinned to one wire format.
    internal const string JavaSecret = "test-secret";
    internal const string JavaTimestamp = "1700000000";
    internal const string JavaBody = """{"deliveryId":"d-1","eventType":"USER_DELETED"}""";
    internal const string JavaSignature = "sha256=a0c0167ad91ea2136991c84e9dd27a8e205b02f4f28be604665cdd7704f24a1f";

    private static readonly byte[] JavaBodyBytes = Encoding.UTF8.GetBytes(JavaBody);

    private static WebhookSignatureVerifier At(long epochSeconds, out FakeTimeProvider time)
    {
        time = new FakeTimeProvider(DateTimeOffset.FromUnixTimeSeconds(epochSeconds));
        return new WebhookSignatureVerifier(time);
    }

    [Fact]
    public void ComputeSignature_MatchesJavaSpiVector()
    {
        Assert.Equal(JavaSignature, WebhookSignatureVerifier.ComputeSignature(JavaSecret, JavaTimestamp, JavaBodyBytes));
    }

    [Fact]
    public void VerifySignature_AcceptsJavaVector()
    {
        var verifier = At(1700000000, out _);
        Assert.True(verifier.VerifySignature(JavaSecret, JavaTimestamp, JavaSignature, JavaBodyBytes).IsValid);
    }

    [Fact]
    public void VerifySignature_RequiresTheSha256Prefix()
    {
        var verifier = At(1700000000, out _);
        var bareHex = JavaSignature["sha256=".Length..];

        var bare = verifier.VerifySignature(JavaSecret, JavaTimestamp, bareHex, JavaBodyBytes);
        Assert.False(bare.IsValid);
        Assert.Contains("sha256=", bare.Error!, StringComparison.Ordinal);

        // The prefix is case-sensitive, exactly as the Java signer emits it.
        Assert.False(verifier.VerifySignature(JavaSecret, JavaTimestamp, "SHA256=" + bareHex, JavaBodyBytes).IsValid);
    }

    [Fact]
    public void VerifySignature_RejectsTamperedBodyWrongSecretAndWrongTimestamp()
    {
        var verifier = At(1700000000, out _);

        var tampered = verifier.VerifySignature(JavaSecret, JavaTimestamp, JavaSignature, Encoding.UTF8.GetBytes("""{"deliveryId":"d-1","eventType":"USER_UPDATED"}"""));
        Assert.False(tampered.IsValid);
        Assert.Contains("mismatch", tampered.Error!, StringComparison.OrdinalIgnoreCase);

        Assert.False(verifier.VerifySignature("other-secret", JavaTimestamp, JavaSignature, JavaBodyBytes).IsValid);

        // The timestamp is part of the MAC: a different (still fresh) timestamp does not verify.
        Assert.False(verifier.VerifySignature(JavaSecret, "1700000001", JavaSignature, JavaBodyBytes).IsValid);
    }

    [Fact]
    public void VerifySignature_AcceptsExactlyPlusMinus60Seconds_AndRejectsBeyond()
    {
        const long Now = 1700000000;
        var verifier = At(Now, out _);
        string Sign(long ts) => WebhookSignatureVerifier.ComputeSignature(JavaSecret, ts.ToString(System.Globalization.CultureInfo.InvariantCulture), JavaBodyBytes);
        bool Check(long ts) => verifier.VerifySignature(JavaSecret, ts.ToString(System.Globalization.CultureInfo.InvariantCulture), Sign(ts), JavaBodyBytes).IsValid;

        Assert.True(Check(Now - 60));
        Assert.True(Check(Now + 60));
        Assert.False(Check(Now - 61));
        Assert.False(Check(Now + 61));

        var stale = verifier.VerifySignature(JavaSecret, (Now - 61).ToString(System.Globalization.CultureInfo.InvariantCulture), Sign(Now - 61), JavaBodyBytes);
        Assert.Contains("window", stale.Error!, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void VerifySignature_RejectsMissingSecretMissingHeadersAndMalformedValues()
    {
        var verifier = At(1700000000, out _);

        Assert.False(verifier.VerifySignature(null, JavaTimestamp, JavaSignature, JavaBodyBytes).IsValid);
        Assert.False(verifier.VerifySignature(string.Empty, JavaTimestamp, JavaSignature, JavaBodyBytes).IsValid);
        Assert.False(verifier.VerifySignature(JavaSecret, null, JavaSignature, JavaBodyBytes).IsValid);
        Assert.False(verifier.VerifySignature(JavaSecret, JavaTimestamp, null, JavaBodyBytes).IsValid);
        Assert.False(verifier.VerifySignature(JavaSecret, "not-a-number", JavaSignature, JavaBodyBytes).IsValid);
        Assert.False(verifier.VerifySignature(JavaSecret, "-1700000000", JavaSignature, JavaBodyBytes).IsValid);
        Assert.False(verifier.VerifySignature(JavaSecret, JavaTimestamp, "sha256=not-valid-hex!", JavaBodyBytes).IsValid);
        Assert.False(verifier.VerifySignature(JavaSecret, JavaTimestamp, "sha256=" + new string('z', 64), JavaBodyBytes).IsValid);
        Assert.False(verifier.VerifySignature(JavaSecret, JavaTimestamp, "sha256=abcd", JavaBodyBytes).IsValid);
    }

    [Fact]
    public void VerifySignature_NeverTouchesTheReplayCache()
    {
        var verifier = At(1700000000, out _);
        Assert.True(verifier.VerifySignature(JavaSecret, JavaTimestamp, JavaSignature, JavaBodyBytes).IsValid);
        Assert.True(verifier.VerifySignature(JavaSecret, JavaTimestamp, JavaSignature, JavaBodyBytes).IsValid);
        Assert.Equal(DeliveryReservation.Reserved, verifier.TryReserveDelivery("d-1"));
    }

    [Fact]
    public void TryReserveDelivery_ReportsDuplicatesWithinTheReplayWindow_AndExpires()
    {
        var verifier = At(1700000000, out var time);

        Assert.Equal(DeliveryReservation.Reserved, verifier.TryReserveDelivery("d-1"));
        Assert.Equal(DeliveryReservation.Duplicate, verifier.TryReserveDelivery("d-1"));
        Assert.Equal(DeliveryReservation.Reserved, verifier.TryReserveDelivery("d-2"));

        time.Advance(WebhookSignatureVerifier.ReplayWindow - TimeSpan.FromSeconds(1));
        Assert.Equal(DeliveryReservation.Duplicate, verifier.TryReserveDelivery("d-1"));

        time.Advance(TimeSpan.FromSeconds(1));
        Assert.Equal(DeliveryReservation.Reserved, verifier.TryReserveDelivery("d-1"));
    }

    [Fact]
    public void ReplayWindow_CoversTheWholeTimestampAcceptanceWindow()
    {
        // A delivery accepted at -60 s must still be remembered when its timestamp would be +60 s fresh.
        Assert.True(WebhookSignatureVerifier.ReplayWindow >= WebhookSignatureVerifier.MaxSkew * 2);
    }

    [Fact]
    public void ReleaseDelivery_LetsTheSendersRetryThrough()
    {
        var verifier = At(1700000000, out _);
        Assert.Equal(DeliveryReservation.Reserved, verifier.TryReserveDelivery("d-1"));
        verifier.ReleaseDelivery("d-1");
        Assert.Equal(DeliveryReservation.Reserved, verifier.TryReserveDelivery("d-1"));
    }

    [Fact]
    public void Headers_MatchTheJavaSigner()
    {
        Assert.Equal("X-KC-Timestamp", WebhookSignatureVerifier.TimestampHeader);
        Assert.Equal("X-KC-Delivery-Id", WebhookSignatureVerifier.DeliveryHeader);
        Assert.Equal("X-KC-Signature", WebhookSignatureVerifier.SignatureHeader);
        Assert.Equal("X-KC-Event-Type", WebhookSignatureVerifier.EventTypeHeader);
    }
}
