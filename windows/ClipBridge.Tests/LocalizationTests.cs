using ClipBridge.Localization;
using ClipBridge.Storage;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace ClipBridge.Tests;

[TestClass]
public sealed class LocalizationTests
{
    [TestMethod]
    public void AppSettings_DefaultsToEnglish()
    {
        var settings = new AppSettings();
        Assert.AreEqual("en", settings.Language);
    }

    [TestMethod]
    public void Strings_NormalizeLanguage_DefaultsToEnglish()
    {
        Assert.AreEqual("en", Strings.NormalizeLanguage(null));
        Assert.AreEqual("en", Strings.NormalizeLanguage(""));
        Assert.AreEqual("en", Strings.NormalizeLanguage("en"));
        Assert.AreEqual("en", Strings.NormalizeLanguage("fr-FR"));
        Assert.AreEqual("zh", Strings.NormalizeLanguage("zh"));
        Assert.AreEqual("zh", Strings.NormalizeLanguage("zh-CN"));
    }

    [TestMethod]
    public void Strings_ToggleSwitchesBetweenEnglishAndChinese()
    {
        Strings.SetLanguage("en");
        Assert.IsFalse(Strings.IsChinese);
        Assert.AreEqual("中文", Strings.LangToggleLabel);
        Assert.IsTrue(Strings.WindowTitle.Contains("v1.0.0"));
        Assert.IsTrue(Strings.TrayTooltip.Length <= 63);

        Assert.AreEqual("zh", Strings.ToggleLanguage());
        Assert.IsTrue(Strings.IsChinese);
        Assert.AreEqual("EN", Strings.LangToggleLabel);
        Assert.IsTrue(Strings.TrayTooltip.Length <= 63);

        Strings.SetLanguage("en");
    }

    [TestMethod]
    public void Strings_EnglishMode_ContainsNoUnexpectedCjk()
    {
        Strings.SetLanguage("en");
        var cjkPattern = @"[\u4e00-\u9fff\u3000-\u303f\uff00-\uffef]";
        var allowedToggleProps = new HashSet<string> { nameof(Strings.LangToggleLabel), nameof(Strings.TrayLang) };
        var props = typeof(Strings).GetProperties(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Static);
        foreach (var prop in props)
        {
            if (prop.PropertyType != typeof(string) || allowedToggleProps.Contains(prop.Name))
                continue;
            var value = (string?)prop.GetValue(null) ?? string.Empty;
            Assert.IsFalse(
                System.Text.RegularExpressions.Regex.IsMatch(value, cjkPattern),
                $"Unexpected CJK character in English Strings.{prop.Name}: {value}");
        }

        var sampleMethodOutputs = new[]
        {
            Strings.StatusStealthActive(60),
            Strings.Fingerprint("K-1234-5678"),
            Strings.BalloonReceivedBody(42),
            Strings.LogLoadedKey("K-1234-5678"),
            Strings.LogKeyRotated("K-9999-0000"),
            Strings.LogStartFailed("error"),
            Strings.LogClipMasked(12),
            Strings.LogClipPlain(12, "hello"),
            Strings.LogClipError("busy"),
            Strings.LogSaveFailed("io"),
            Strings.ServiceError("err"),
            Strings.WriteError("err"),
            Strings.NotifyError("err"),
            Strings.ServiceStarted("K-1234-5678"),
            Strings.AdvertisingError("err"),
            Strings.AdvertisingStopped("err"),
            Strings.RequestError("err"),
            Strings.NotifyInterrupted("err"),
            Strings.PskSize(16),
            Strings.DeviceBlocked("dev-1"),
            Strings.ChunkLockout("dev-1", "bad"),
            Strings.RejectedChunk("dev-1", "bad"),
            Strings.EmptyMessage("dev-1"),
            Strings.BadHandshake("dev-1"),
            Strings.BadPoint("dev-1"),
            Strings.BadFinish("dev-1"),
            Strings.AuthLockout("dev-1"),
            Strings.BadPairingKey("dev-1"),
            Strings.UnauthorizedWrite("dev-1"),
            Strings.ExpiredSession("dev-1"),
            Strings.ReplayBlocked("dev-1", 1, 2),
            Strings.UnsupportedPayload(9),
            Strings.BadCiphertext("dev-1"),
            Strings.UnknownMessage(0xFF, "dev-1"),
            Strings.ClipboardLimit(64),
            Strings.InvalidSymbol('!'),
            Strings.PairingLength(16, 8),
        };
        foreach (var value in sampleMethodOutputs)
        {
            Assert.IsFalse(
                System.Text.RegularExpressions.Regex.IsMatch(value, cjkPattern),
                $"Unexpected CJK character in English Strings method output: {value}");
        }
    }
}
