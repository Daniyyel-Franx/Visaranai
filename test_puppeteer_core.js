const puppeteer = require('puppeteer-core');
const path = require('path');

(async () => {
    // Find chrome path
    const executablePath = "C:\\Users\\danuf\\.cache\\puppeteer\\chrome\\win64-155.0.8059.39\\chrome-win64\\chrome.exe";
    const browser = await puppeteer.launch({ executablePath, headless: "new" });
    const page = await browser.newPage();
    
    // Go to the dashboard
    await page.goto('http://localhost:3000', { waitUntil: 'networkidle2' });
    
    // Wait for incidents to load and click on INC-BC8EC6A3A1
    await page.waitForSelector('text/INC-BC8EC6A3A1', { timeout: 10000 });
    await page.click('text/INC-BC8EC6A3A1');
    
    // Wait a sec for render
    await new Promise(r => setTimeout(r, 2000));
    
    // Evaluate in page context
    const edges = await page.evaluate(() => {
        const edgeElements = document.querySelectorAll('.react-flow__edge-path');
        return Array.from(edgeElements).map(e => ({
            d: e.getAttribute('d'),
            stroke: e.getAttribute('stroke'),
            strokeWidth: e.getAttribute('stroke-width'),
        }));
    });
    
    console.log(`Found ${edges.length} edge paths in the DOM.`);
    if (edges.length > 0) {
        console.log(edges[0]);
    } else {
        const anyEdge = await page.evaluate(() => document.querySelector('.react-flow__edges')?.innerHTML.substring(0, 500));
        console.log("Edges HTML slice:", anyEdge);
    }
    
    await browser.close();
})();
