using KeePass.UI;
using KeePass2Trezor.Device;
using KeePass2Trezor.PerEntry;
using KeePass2Trezor.Properties;
using System;
using System.ComponentModel;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace KeePass2Trezor.Forms
{
    /// <summary>
    /// The dialog of a device request: one window from connecting to the confirmation, whose content follows the device
    /// state. It shows the PIN pad when the device asks for the PIN, and on an error offers to retry.
    /// </summary>
    /// <remarks>
    /// <para>Device state changes arrive on device threads. The handler only posts <see cref="Sync"/> to the UI thread,
    /// and <see cref="Sync"/> reads the state the device is in now, so a change is never lost and the window is never
    /// touched from another thread. A timer runs <see cref="Sync"/> too: it notices the end of the request and a cancel
    /// asked for by the caller.</para>
    /// <para>The dialog ends with <see cref="DialogResult.OK"/> when the request succeeded, <see cref="DialogResult.Abort"/>
    /// when it failed with an error the caller handles (<see cref="Task"/> holds it), and <see cref="DialogResult.Cancel"/>
    /// when the user cancelled.</para>
    /// </remarks>
    internal sealed class TrezorRequestForm : Form
    {
        private enum Page
        {
            None,
            Info,
            Pin,
            Error
        }

        // Design units: pixels of KeePass's 6x13 dialog font, scaled to the actual font like KeePass's dialogs.
        private const int DialogWidth = 339;
        private const int Side = 24;
        private const int BannerHeight = 60;
        private const int ContentGap = 24;
        private const int PictureGap = 18;
        private const int RowGap = 6;
        private const int GroupGap = 12;
        private const int KeyHeight = 57;
        // The page's action (Unlock, Retry): a button as wide as the page, matching the keypad.
        private const int ActionHeight = 45;

        private static Image s_bannerIcon;
        private static Image s_deviceImage;
        private static Image s_warningImage;

        private readonly IKeyProviderDevice _device;
        private readonly Func<IKeyProviderDevice, Task<byte[]>> _request;
        private readonly RequestTexts _texts;
        private readonly RunOptions _options;

        private readonly IContainer _components = new Container();
        private readonly Timer _timer;
        private readonly Font _messageFont = new Font("Calibri", 16F);
        private readonly Font _pinFont = new Font("Microsoft Sans Serif", 16F);
        private readonly Font _backspaceFont = new Font("Calibri", 14F);

        private readonly PictureBox _banner = new PictureBox();

        private readonly Panel _infoPage = new Panel();
        private readonly PictureBox _picture = new PictureBox();
        private readonly Label _message = new Label();

        private readonly Panel _pinPage = new Panel();
        private readonly Label _pinHint = new Label();
        private readonly TextBox _pinBox = new TextBox();
        private readonly Button _backspace = new Button();
        private readonly Button[] _keys = new Button[9];
        private readonly Button _unlock = new Button();

        private readonly Panel _errorPage = new Panel();
        private readonly PictureBox _errorIcon = new PictureBox();
        private readonly Label _errorText = new Label();
        private readonly Label _errorHint = new Label();
        private readonly Button _retry = new Button();

        private SizeF _scale = new SizeF(1F, 1F);
        private int _contentHeight;
        private Page _page = Page.None;
        private string _caption;
        private int _shownVersion = -1;
        private int _stateSince = Environment.TickCount;
        private bool _finished;

        public TrezorRequestForm(IKeyProviderDevice device, Func<IKeyProviderDevice, Task<byte[]>> request, Task<byte[]> task,
            RequestTexts texts, RunOptions options)
        {
            if (device == null)
                throw new ArgumentNullException("device");
            if (request == null)
                throw new ArgumentNullException("request");
            if (task == null)
                throw new ArgumentNullException("task");
            if (texts == null)
                throw new ArgumentNullException("texts");
            _device = device;
            _request = request;
            _texts = texts;
            _options = options ?? new RunOptions();
            Task = task;

            Text = texts.WindowTitle;
            AutoScaleMode = AutoScaleMode.None;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            ShowInTaskbar = false;
            StartPosition = FormStartPosition.CenterParent;
            KeyPreview = true;
            TopMost = _options.TopMost;
            if (KeePass.Program.MainForm != null)
                Icon = KeePass.Program.MainForm.Icon;

            _timer = new Timer(_components) { Interval = 50 };
            _timer.Tick += (sender, e) => Sync();

            BuildInfoPage();
            BuildPinPage();
            BuildErrorPage();

            Controls.Add(_banner);
            Controls.Add(_infoPage);
            Controls.Add(_pinPage);
            Controls.Add(_errorPage);
        }

        /// <summary>
        /// The request in progress, or the last one: a retry starts a new one.
        /// </summary>
        public Task<byte[]> Task { get; private set; }

        /// <summary>
        /// No Trezor was connected within <see cref="RunOptions.NoDeviceTimeoutMs"/>.
        /// </summary>
        public bool NoDevice { get; private set; }

        #region Building

        private void BuildInfoPage()
        {
            _picture.SizeMode = PictureBoxSizeMode.Normal;
            _picture.Image = DeviceImage;
            _message.Font = _messageFont;
            _message.TextAlign = ContentAlignment.TopCenter;
            _message.UseMnemonic = false;
            _infoPage.Controls.Add(_picture);
            _infoPage.Controls.Add(_message);
        }

        private void BuildPinPage()
        {
            _pinHint.Text = Resources.PinKeypadHint;
            _pinHint.AutoSize = true;
            _pinHint.UseMnemonic = false;

            _pinBox.Font = _pinFont;
            _pinBox.Enabled = false;
            _pinBox.ReadOnly = true;
            _pinBox.UseSystemPasswordChar = true;
            _pinBox.WordWrap = false;
            _pinBox.TabStop = false;

            _backspace.Font = _backspaceFont;
            _backspace.Text = "←";
            _backspace.TabStop = false;
            _backspace.UseVisualStyleBackColor = true;
            _backspace.Click += (sender, e) => RemoveDigit();

            _pinPage.Controls.Add(_pinHint);
            _pinPage.Controls.Add(_pinBox);
            _pinPage.Controls.Add(_backspace);

            // The keys show the same dot as the PIN box shows per digit: the same font gives it the same size, and the
            // color of disabled text (the box is disabled) the same gray.
            for (int i = 0; i < _keys.Length; i++)
            {
                int digit = i + 1;
                var key = new Button
                {
                    Text = "●",
                    Font = _pinFont,
                    ForeColor = SystemColors.GrayText,
                    TabStop = false,
                    UseVisualStyleBackColor = true
                };
                key.Click += (sender, e) => AddDigit(digit);
                _keys[i] = key;
                _pinPage.Controls.Add(key);
            }

            _unlock.Text = Resources.ButtonUnlock;
            _unlock.UseVisualStyleBackColor = true;
            _unlock.Click += (sender, e) => SubmitPin();
            _pinPage.Controls.Add(_unlock);
        }

        private void BuildErrorPage()
        {
            _errorIcon.SizeMode = PictureBoxSizeMode.Normal;
            _errorIcon.Image = WarningImage;
            _errorText.UseMnemonic = false;
            _errorHint.UseMnemonic = false;
            _errorHint.Text = Resources.ErrorRetryHint;
            _retry.Text = Resources.ButtonRetry;
            _retry.UseVisualStyleBackColor = true;
            _retry.Click += (sender, e) => Retry();
            _errorPage.Controls.Add(_errorIcon);
            _errorPage.Controls.Add(_errorText);
            _errorPage.Controls.Add(_errorHint);
            _errorPage.Controls.Add(_retry);
        }

        #endregion

        #region Layout

        protected override void OnLoad(EventArgs e)
        {
            // First, because it may change the font, and the sizes follow the font.
            GlobalWindowManager.AddWindow(this);
            _scale = PluginDialog.GetScale(Font);

            int width = ScaleX(DialogWidth);
            _banner.SetBounds(0, 0, width, ScaleY(BannerHeight));

            // As high as the tallest page the request can show, so the window keeps its size while the device works.
            int height = LayoutPin();
            foreach (var message in new[] { Resources.ConnectTrezorMessage, Resources.TrezorWorkingMessage, _texts.ConfirmMessage, "Trezor" })
                height = Math.Max(height, InfoHeight(message));
            _contentHeight = height;
            LayoutFrame();
            LayoutPin();

            _device.OnChangeState += OnDeviceStateChanged;
            Sync();
            _timer.Start();

            base.OnLoad(e);
        }

        private int ContentWidth
        {
            get { return ScaleX(DialogWidth) - 2 * ScaleX(Side); }
        }

        /// <summary>
        /// Place the pages for the current content height, and size the window.
        /// </summary>
        private void LayoutFrame()
        {
            int top = _banner.Bottom + ScaleY(ContentGap);
            foreach (var page in new[] { _infoPage, _pinPage, _errorPage })
                page.SetBounds(ScaleX(Side), top, ContentWidth, _contentHeight);
            ClientSize = new Size(ScaleX(DialogWidth), top + _contentHeight + ScaleY(Side));
        }

        /// <summary>
        /// Grow the pages when one needs more room than they have. The window grows downward and keeps its place.
        /// </summary>
        private void EnsureContentHeight(int height)
        {
            if (height <= _contentHeight)
                return;
            _contentHeight = height;
            LayoutFrame();
            LayoutInfo();
            LayoutPin();
        }

        private int InfoHeight(string message)
        {
            return _picture.Image.Height + ScaleY(PictureGap) + TextHeight(_message, message, ContentWidth);
        }

        /// <summary>
        /// The device picture with the message centered below it, the two centered in the page.
        /// </summary>
        private void LayoutInfo()
        {
            int width = ContentWidth;
            var image = _picture.Image;
            int textHeight = TextHeight(_message, _message.Text, width);
            int block = image.Height + ScaleY(PictureGap) + textHeight;
            EnsureContentHeight(block);

            int top = Math.Max(0, (_contentHeight - block) / 2);
            _picture.SetBounds((width - image.Width) / 2, top, image.Width, image.Height);
            _message.SetBounds(0, _picture.Bottom + ScaleY(PictureGap), width, textHeight);
        }

        /// <summary>
        /// The hint, the PIN box with the backspace button, the keypad and the Unlock button, centered in the page.
        /// </summary>
        /// <returns>The height the page needs.</returns>
        private int LayoutPin()
        {
            int width = ContentWidth;
            int gapX = ScaleX(RowGap);
            int gapY = ScaleY(RowGap);

            _pinHint.MaximumSize = new Size(width, 0);
            int hintHeight = _pinHint.GetPreferredSize(new Size(width, 0)).Height;
            int rowHeight = _pinBox.PreferredHeight;
            int keyHeight = ScaleY(KeyHeight);
            int keypadHeight = 3 * keyHeight + 2 * gapY;
            int block = hintHeight + gapY + rowHeight + ScaleY(GroupGap) + keypadHeight + ScaleY(GroupGap) + ScaleY(ActionHeight);

            int top = Math.Max(0, (_contentHeight - block) / 2);
            _pinHint.Location = new Point(0, top);
            int rowTop = top + hintHeight + gapY;
            // The backspace button is a square as high as the box.
            _backspace.SetBounds(width - rowHeight, rowTop, rowHeight, rowHeight);
            _pinBox.SetBounds(0, rowTop, _backspace.Left - gapX, rowHeight);

            // The layout of a phone keypad, as the device shows it: 7 8 9 at the top.
            int keysTop = rowTop + rowHeight + ScaleY(GroupGap);
            for (int i = 0; i < _keys.Length; i++)
            {
                int row = 2 - i / 3;
                int column = i % 3;
                int left = column * (width + gapX) / 3;
                int right = (column + 1) * (width + gapX) / 3 - gapX;
                _keys[i].SetBounds(left, keysTop + row * (keyHeight + gapY), right - left, keyHeight);
            }

            _unlock.SetBounds(0, keysTop + keypadHeight + ScaleY(GroupGap), width, ScaleY(ActionHeight));
            return block;
        }

        /// <summary>
        /// The warning icon, and next to it the error and what to do, centered in the page.
        /// </summary>
        private void LayoutError()
        {
            var image = _errorIcon.Image;
            int textLeft = image.Width + ScaleX(GroupGap);
            int textWidth = ContentWidth - textLeft;
            int textHeight = TextHeight(_errorText, _errorText.Text, textWidth);
            int hintHeight = TextHeight(_errorHint, _errorHint.Text, textWidth);
            int block = Math.Max(image.Height, textHeight + ScaleY(GroupGap) + hintHeight);
            int actionHeight = ScaleY(ActionHeight);
            EnsureContentHeight(block + ScaleY(GroupGap) + actionHeight);

            // Retry where the PIN page has Unlock; the message centered in the room above it.
            int actionTop = _contentHeight - actionHeight;
            int top = Math.Max(0, (actionTop - ScaleY(GroupGap) - block) / 2);
            _errorIcon.SetBounds(0, top, image.Width, image.Height);
            _errorText.SetBounds(textLeft, top, textWidth, textHeight);
            _errorHint.SetBounds(textLeft, _errorText.Bottom + ScaleY(GroupGap), textWidth, hintHeight);
            _retry.SetBounds(0, actionTop, ContentWidth, actionHeight);
        }

        private static int TextHeight(Label label, string text, int width)
        {
            string shown = label.Text;
            label.Text = text ?? string.Empty;
            int height = label.GetPreferredSize(new Size(width, 0)).Height;
            label.Text = shown;
            return height;
        }

        private int ScaleX(int value)
        {
            return (int)Math.Round(value * _scale.Width);
        }

        private int ScaleY(int value)
        {
            return (int)Math.Round(value * _scale.Height);
        }

        #endregion

        #region Device state

        private void OnDeviceStateChanged(object sender, KeyDeviceStateEvent e)
        {
            // Called on device threads.
            try
            {
                if (IsDisposed || !IsHandleCreated)
                    return;
                BeginInvoke((MethodInvoker)Sync);
            }
            catch (ObjectDisposedException)
            {
                // Closed meanwhile.
            }
            catch (InvalidOperationException)
            {
                // The handle was destroyed meanwhile.
            }
        }

        /// <summary>
        /// Bring the dialog up to date with the request and the device. Runs on the UI thread only.
        /// </summary>
        private void Sync()
        {
            if (_finished || IsDisposed)
                return;

            if (_options.CancelRequested != null && _options.CancelRequested())
            {
                Finish(DialogResult.Cancel);
                return;
            }
            if (_page == Page.Error)
                return;
            if (Task.IsCompleted)
            {
                OnRequestEnded();
                return;
            }

            int version;
            KeyDeviceState state;
            string message;
            ReadState(out version, out state, out message);
            if (version != _shownVersion)
            {
                _shownVersion = version;
                _stateSince = Environment.TickCount;
                ShowState(state, message);
            }

            if (state == KeyDeviceState.Disconnected && _options.NoDeviceTimeoutMs > 0
                && unchecked(Environment.TickCount - _stateSince) >= _options.NoDeviceTimeoutMs)
            {
                NoDevice = true;
                Finish(DialogResult.Abort);
            }
        }

        /// <summary>
        /// Read a state together with its message: the device may change between the two reads.
        /// </summary>
        private void ReadState(out int version, out KeyDeviceState state, out string message)
        {
            do
            {
                version = _device.StateVersion;
                state = _device.State;
                message = _device.StateMessage;
            }
            while (version != _device.StateVersion);
        }

        private void ShowState(KeyDeviceState state, string message)
        {
            switch (state)
            {
                case KeyDeviceState.Disconnected:
                    ShowInfo(Resources.ConnectTrezorCaption, Resources.ConnectTrezorMessage);
                    break;
                case KeyDeviceState.Connected:
                    ShowInfo(Resources.ConnectedTrezorCaption, message);
                    break;
                case KeyDeviceState.Processing:
                    ShowInfo(Resources.TrezorWorkingCaption, Resources.TrezorWorkingMessage);
                    break;
                case KeyDeviceState.WaitConfirmation:
                    ShowInfo(Resources.ConfirmTrezorCaption, _texts.ConfirmMessage);
                    break;
                case KeyDeviceState.WaitPIN:
                case KeyDeviceState.WaitPassphrase:
                    ShowPin();
                    break;
                default:
                    // Confirmed or Error: the request ends by itself.
                    break;
            }
        }

        private void OnRequestEnded()
        {
            if (Task.Status == TaskStatus.RanToCompletion)
            {
                Finish(DialogResult.OK);
                return;
            }
            if (Task.IsCanceled)
            {
                Finish(DialogResult.Cancel);
                return;
            }

            var error = TrezorRequestRunner.Unwrap(Task.Exception);
            if (TrezorRequestRunner.OffersRetry(error, _options))
                ShowError(error);
            else
                Finish(DialogResult.Abort);
        }

        private void Finish(DialogResult result)
        {
            _finished = true;
            _timer.Stop();
            DialogResult = result;
        }

        #endregion

        #region Pages

        private void ShowInfo(string caption, string message)
        {
            SetCaption(caption);
            _message.Text = message ?? string.Empty;
            LayoutInfo();
            ShowPage(Page.Info);
        }

        private void ShowPin()
        {
            SetCaption(Resources.PinCaption);
            // The device shows a new layout for every PIN request.
            _pinBox.Text = string.Empty;
            ShowPage(Page.Pin);
        }

        private void ShowError(Exception error)
        {
            SetCaption(Resources.ErrorCaption);
            _errorText.Text = DeviceErrors.Describe(error);
            LayoutError();
            ShowPage(Page.Error);
        }

        private void ShowPage(Page page)
        {
            _page = page;
            _infoPage.Visible = page == Page.Info;
            _pinPage.Visible = page == Page.Pin;
            _errorPage.Visible = page == Page.Error;

            if (page == Page.Pin)
                ActiveControl = _unlock;
            else if (page == Page.Error)
                ActiveControl = _retry;
        }

        private void SetCaption(string caption)
        {
            if (caption == _caption)
                return;
            _caption = caption;
            // KeePass caches banner images: they must not be disposed here.
            BannerFactory.CreateBannerEx(this, _banner, BannerIcon, caption, _texts.Description);
        }

        #endregion

        #region User actions

        private void AddDigit(int digit)
        {
            if (_page == Page.Pin)
                _pinBox.AppendText(digit.ToString());
        }

        private void RemoveDigit()
        {
            if (_page == Page.Pin && _pinBox.TextLength > 0)
                _pinBox.Text = _pinBox.Text.Substring(0, _pinBox.TextLength - 1);
        }

        private void SubmitPin()
        {
            if (_page != Page.Pin)
                return;
            string pin = _pinBox.Text;
            _pinBox.Text = string.Empty;
            _device.SetPin(pin);
            Sync();
        }

        private void Retry()
        {
            if (_page != Page.Error || _finished)
                return;

            // Read before the new request starts: the device still reports the failed one, and the new one changes the
            // state as soon as it starts, possibly before this method continues.
            int failedVersion = _device.StateVersion;
            Task<byte[]> task;
            try
            {
                task = _request(_device);
            }
            catch (Exception ex)
            {
                ShowError(ex);
                return;
            }

            Task = task;
            _shownVersion = failedVersion;
            ShowInfo(Resources.TrezorWorkingCaption, Resources.TrezorWorkingMessage);
        }

        protected override void OnKeyDown(KeyEventArgs e)
        {
            if (_page == Page.Pin)
            {
                if (e.KeyCode >= Keys.NumPad1 && e.KeyCode <= Keys.NumPad9)
                {
                    AddDigit(e.KeyCode - Keys.NumPad0);
                    e.Handled = true;
                }
                else if (e.KeyCode == Keys.Back)
                {
                    RemoveDigit();
                    e.Handled = true;
                }
            }
            base.OnKeyDown(e);
        }

        protected override bool ProcessDialogKey(Keys keyData)
        {
            switch (keyData)
            {
                case Keys.Enter:
                    // Always the page's action. WinForms would press the focused button instead, and a keypad key that
                    // was clicked has the focus: Enter would add a digit.
                    if (_page == Page.Pin)
                        SubmitPin();
                    else if (_page == Page.Error)
                        Retry();
                    return true;

                case Keys.Escape:
                    Finish(DialogResult.Cancel);
                    return true;

                default:
                    return base.ProcessDialogKey(keyData);
            }
        }

        #endregion

        protected override void OnFormClosed(FormClosedEventArgs e)
        {
            _finished = true;
            _timer.Stop();
            _device.OnChangeState -= OnDeviceStateChanged;
            GlobalWindowManager.RemoveWindow(this);
            base.OnFormClosed(e);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _device.OnChangeState -= OnDeviceStateChanged;
                _components.Dispose();
                _messageFont.Dispose();
                _pinFont.Dispose();
                _backspaceFont.Dispose();
            }
            base.Dispose(disposing);
        }

        #region Images

        private static Image BannerIcon
        {
            get { return s_bannerIcon ?? (s_bannerIcon = Utility.LoadImageResource("trezor48x48.png")); }
        }

        /// <summary>
        /// The device picture, cropped to its visible part so that the device itself is what gets centered, and scaled
        /// for the DPI.
        /// </summary>
        private static Image DeviceImage
        {
            get
            {
                if (s_deviceImage == null)
                {
                    using (var image = Utility.LoadImageResource("ts3.png"))
                        s_deviceImage = ScaleForDpi(CropTransparentBorder(image));
                }
                return s_deviceImage;
            }
        }

        private static Image WarningImage
        {
            get { return s_warningImage ?? (s_warningImage = ScaleForDpi(SystemIcons.Warning.ToBitmap())); }
        }

        private static Image ScaleForDpi(Image image)
        {
            var scaled = DpiUtil.ScaleImage(image, false);
            if (!ReferenceEquals(scaled, image))
                image.Dispose();
            return scaled;
        }

        private static Bitmap CropTransparentBorder(Image image)
        {
            using (var bitmap = new Bitmap(image))
            {
                int left = bitmap.Width, top = bitmap.Height, right = -1, bottom = -1;
                for (int y = 0; y < bitmap.Height; y++)
                {
                    for (int x = 0; x < bitmap.Width; x++)
                    {
                        if (bitmap.GetPixel(x, y).A == 0)
                            continue;
                        left = Math.Min(left, x);
                        right = Math.Max(right, x);
                        top = Math.Min(top, y);
                        bottom = Math.Max(bottom, y);
                    }
                }
                if (right < 0)
                    return new Bitmap(bitmap);

                var bounds = new Rectangle(left, top, right - left + 1, bottom - top + 1);
                var cropped = new Bitmap(bounds.Width, bounds.Height, PixelFormat.Format32bppArgb);
                using (var g = Graphics.FromImage(cropped))
                {
                    g.CompositingMode = CompositingMode.SourceCopy;
                    g.DrawImage(bitmap, new Rectangle(0, 0, bounds.Width, bounds.Height), bounds, GraphicsUnit.Pixel);
                }
                return cropped;
            }
        }

        #endregion
    }
}
