const views = {
  login: document.getElementById("login-view"),
  otp: document.getElementById("otp-view"),
  dashboard: document.getElementById("dashboard-view"),
  forgot: document.getElementById("forgot-view"),
};

function show(name) {
  Object.entries(views).forEach(([key, view]) => {
    view.hidden = key !== name;
  });
  history.replaceState(null, "", name === "login" ? "#login" : `#${name}`);
}

document.getElementById("login-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const username = document.getElementById("username").value.trim();
  const password = document.getElementById("password").value;
  if (username === "demo-admin" && password === "demo-password") {
    show("otp");
  } else {
    alert("Demo login only: use demo-admin / demo-password.");
  }
});

document.getElementById("otp-form").addEventListener("submit", (event) => {
  event.preventDefault();
  if (document.getElementById("otp").value === "123456") {
    show("dashboard");
  } else {
    alert("Demo OTP is 123456.");
  }
});

document.getElementById("otp-back").addEventListener("click", () => show("login"));
document.getElementById("logout").addEventListener("click", () => show("login"));

window.addEventListener("hashchange", () => {
  const route = location.hash.slice(1);
  show(["login", "otp", "dashboard", "forgot"].includes(route) ? route : "login");
});

const initialRoute = location.hash.slice(1);
show(["login", "otp", "dashboard", "forgot"].includes(initialRoute) ? initialRoute : "login");
