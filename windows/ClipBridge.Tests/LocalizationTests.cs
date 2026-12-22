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
}
