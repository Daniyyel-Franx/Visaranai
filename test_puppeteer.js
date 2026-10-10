const puppeteer = require('puppeteer');

(async () => {
    const browser = await puppeteer.launch({ headless: "new" });
    const page = await browser.newPage();
    
    // Go to the dashboard
    await page.goto('http://localhost:3000', { waitUntil: 'networkidle2' });
    
    // Wait for incidents to load and click on INC-BC8EC6A3A1
    await page.waitForSelector('text/INC-BC8EC6A3A1', { timeout: 10000 });
    
    // Evaluate in page context
    const edges = await page.evaluate(() => {
        const edgeElements = document.querySelectorAll('.react-flow__edge');
        return Array.from(edgeElements).map(e => e.outerHTML);
    });
    
    console.log(`Found ${edges.length} edges in the DOM.`);
    if (edges.length > 0) {
        console.log(edges[0]); // Print the first edge to see its structure
    }
    
    await browser.close();
})();
