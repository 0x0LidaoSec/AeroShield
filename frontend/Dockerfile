FROM node:20-alpine

WORKDIR /app

# Install dependencies first (layer caching)
COPY package.json package-lock.json* ./
RUN npm install

# Copy source code
COPY . .

EXPOSE 5173

# Vite dev server — listen on all interfaces for Docker
CMD ["npm", "run", "dev"]
