const gallery = document.querySelector(".product-gallery");
if (gallery) {
  const controls = document.querySelector(".gallery-controls");
  const [previous, next] = controls.querySelectorAll("button");

  function updateControls() {
    const end = gallery.scrollWidth - gallery.clientWidth;
    controls.hidden = end <= 1;
    previous.disabled = gallery.scrollLeft <= 1;
    next.disabled = gallery.scrollLeft >= end - 1;
  }

  function advance(direction) {
    const slides = gallery.children;
    const step = slides[1].offsetLeft - slides[0].offsetLeft;
    gallery.scrollBy({left: direction * step, behavior: "instant"});
  }

  previous.addEventListener("click", () => advance(-1));
  next.addEventListener("click", () => advance(1));
  gallery.addEventListener("scroll", updateControls, {passive: true});
  new ResizeObserver(updateControls).observe(gallery);
  updateControls();
}
