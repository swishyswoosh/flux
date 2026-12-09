const field = document.querySelector('#query');
const status = document.querySelector('#results');
const listings = Array.from(document.querySelectorAll('article'), article => ({
    article,
    text: [article.dataset.keywords, article.closest('.category').querySelector('h2').textContent,
        article.querySelector('h3').textContent, article.querySelector('p').textContent].join(' ').toLowerCase()
}));

function filterListings() {
    const terms = field.value.toLowerCase().trim().split(/\s+/).filter(Boolean);
    let count = 0;
    for (const {article, text} of listings) {
        article.hidden = !terms.every(term => text.includes(term));
        if (!article.hidden) count++;
    }
    for (const section of document.querySelectorAll('.category')) {
        section.hidden = !section.querySelector('article:not([hidden])');
        const heading = section.querySelector('h2');
        document.querySelector(`.category-links a[href="#${heading.id}"]`).hidden = section.hidden;
    }
    status.textContent = !terms.length ? '' : count === 0 ? 'No matching apps.' :
        count === 1 ? '1 matching app' : count + ' matching apps';
}

field.value = new URLSearchParams(location.search).get('q') || '';
filterListings();
field.addEventListener('input', filterListings);
