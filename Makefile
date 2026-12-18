CXX ?= c++
CXXFLAGS ?= -O2 -std=c++17 -Wall -Wextra -Wpedantic
OUT := dist/NPatcher.so

.PHONY: all clean
all: $(OUT)

$(OUT): src/npatcher.cpp src/np_policy.h
	mkdir -p dist
	$(CXX) -m32 -fPIC -fno-exceptions -fno-rtti -fvisibility=hidden -shared $(CXXFLAGS) -Wl,-z,noexecstack -o $@ src/npatcher.cpp -ldl

clean:
	rm -rf build dist
