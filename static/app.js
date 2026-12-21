const countdown = document.getElementById("countdown");
const resend = document.getElementById("resend");

async function updateCountdown() {
  if (!countdown) return;
  const response = await fetch("/otp/status");
  const status = await response.json();
  if (status.expired) {
    countdown.textContent = "Verification code expired. Please click Resend.";
    resend.hidden = false;
    return;
  }
  const minutes = Math.floor(status.seconds / 60);
  const seconds = status.seconds % 60;
  countdown.textContent =
    `Be able to resend verification code in ${String(minutes).padStart(2, "0")}:${String(seconds).padStart(2, "0")}`;
  resend.hidden = true;
  setTimeout(updateCountdown, 1000);
}

updateCountdown();
