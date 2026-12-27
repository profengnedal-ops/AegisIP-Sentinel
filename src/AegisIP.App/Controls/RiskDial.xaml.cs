using System.Windows;
using System.Windows.Controls;

namespace AegisIP.App.Controls;

public partial class RiskDial : UserControl
{
    public static readonly DependencyProperty ScoreProperty =
        DependencyProperty.Register(nameof(Score), typeof(string), typeof(RiskDial), new PropertyMetadata("0.00"));
    public static readonly DependencyProperty ActionLabelProperty =
        DependencyProperty.Register(nameof(ActionLabel), typeof(string), typeof(RiskDial), new PropertyMetadata("MONITOR"));
    public static readonly DependencyProperty ContextTextProperty =
        DependencyProperty.Register(nameof(ContextText), typeof(string), typeof(RiskDial),
            new PropertyMetadata("لا توجد بيانات خدمة مسجلة"));

    public RiskDial()
    {
        InitializeComponent();
    }

    public string Score
    {
        get => (string)GetValue(ScoreProperty);
        set => SetValue(ScoreProperty, value);
    }

    public string ActionLabel
    {
        get => (string)GetValue(ActionLabelProperty);
        set => SetValue(ActionLabelProperty, value);
    }

    public string ContextText
    {
        get => (string)GetValue(ContextTextProperty);
        set => SetValue(ContextTextProperty, value);
    }
}
