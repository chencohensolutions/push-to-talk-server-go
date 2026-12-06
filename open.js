// Talk's link pages (2026-11-24): the words after # are a ptt:// link's own (never sent to this site). "Open in
// Talk" hands them to the app; without it, the latest APK downloads in one tap (talk.apk on the newest release).
(function () {
  var kind = document.documentElement.getAttribute('data-kind');
  var words = location.hash.replace(/^#/, '');
  var app = 'ptt://' + kind + '?' + words;
  var release = 'https://github.com/chencohensolutions/push-to-talk-kmp/releases/latest/download/talk.apk';
  var android = /Android/i.test(navigator.userAgent);
  var open = document.getElementById('open');
  var link = document.getElementById('link');
  if (!words) {
    document.getElementById('missing').hidden = false;
    open.hidden = true;
    return;
  }
  // Without Talk, the invite page comes back marked, so it stays to offer Play and the download (the download copies
  // the invite, which needs a tap); the other pages download the APK as before.
  var fallback = kind === 'invite' ? location.origin + location.pathname + '?nothing=1#' + words : release;
  var cameBack = /[?&]nothing=1/.test(location.search);
  open.href = android
    ? 'intent://' + kind + '?' + words + '#Intent;scheme=ptt;package=com.chencohen.ptt;S.browser_fallback_url=' + encodeURIComponent(fallback) + ';end'
    : app;
  link.textContent = app;
  document.getElementById('copy').onclick = function () {
    navigator.clipboard && navigator.clipboard.writeText(app);
    this.textContent = this.getAttribute('data-done');
  };
  // Onboarding (2026-12-06): Google Play carries the invite through the install (the install referrer, which Talk
  // reads on its first start); a direct download copies it, for Talk's "Paste invite link".
  var play = document.getElementById('play');
  if (play) play.href += '&referrer=' + encodeURIComponent('invite=' + encodeURIComponent(app));
  var download = document.getElementById('download');
  if (download) download.addEventListener('click', function () { navigator.clipboard && navigator.clipboard.writeText(app); });
  // Straight into the app on Android, the page staying for when it isn't installed.
  if (android && !cameBack) setTimeout(function () { location.href = open.href; }, 300);
})();
