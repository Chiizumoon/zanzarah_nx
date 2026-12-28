# Linux PC host. First: analyze.py and translate.py (see tools/run.sh)
SRC := $(wildcard generated/*.cpp) host/main.cpp
OBJ := $(SRC:%.cpp=build/obj/%.o)
build/host: $(OBJ)
	$(CXX) -rdynamic $^ -o $@
build/obj/%.o: %.cpp runtime/cpu.h
	@mkdir -p $(dir $@)
	$(CXX) -O0 -c $< -o $@
