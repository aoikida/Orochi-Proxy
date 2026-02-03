CXX ?= g++
CXXFLAGS ?= -O2 -std=c++17 -Wall -Wextra -pthread

.PHONY: all clean

all: proxy proxy_http

proxy: main.cpp
	$(CXX) $(CXXFLAGS) -o proxy main.cpp

proxy_http: proxy_http.cpp
	$(CXX) $(CXXFLAGS) -o proxy_http proxy_http.cpp

clean:
	rm -f proxy proxy_http
