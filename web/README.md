# soc-lens web pages (React)

The server (`python -m soc_web`) sends the built files in `dist/`, so running soc-lens needs only Python.
Node.js is needed only to change the pages:

    npm install        # once
    npm run dev        # http://localhost:5173, with python -m soc_web running on port 8000
    npm run build      # writes dist/ again
