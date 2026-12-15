// Mejora progresiva: autofoco en el campo de búsqueda si se llega con foco y
// cierre de banners informativos con Escape. Sin dependencias.
document.addEventListener("keydown", (event) => {
  if (event.key === "Escape") {
    document.querySelectorAll(".flash").forEach((el) => el.remove());
  }
});

document.addEventListener("htmx:responseError", (event) => {
  if (event.detail.xhr && event.detail.xhr.status === 401) {
    window.location.href = "/login";
  }
});
