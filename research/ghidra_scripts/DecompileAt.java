// Research helper: decompile the function containing each address passed after --.
// @category NPatcherResearch

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;

public class DecompileAt extends GhidraScript {
    @Override
    public void run() throws Exception {
        DecompInterface decompiler = new DecompInterface();
        decompiler.toggleCCode(true);
        decompiler.toggleSyntaxTree(false);
        decompiler.openProgram(currentProgram);

        for (String arg : getScriptArgs()) {
            Address address = toAddr(Long.decode(arg));
            Function function = getFunctionContaining(address);
            if (function == null) {
                println("NO_FUNCTION_AT " + address);
                continue;
            }

            println("FUNCTION " + function.getEntryPoint() + " " + function.getName()
                + " CONTAINS " + address);
            DecompileResults result = decompiler.decompileFunction(function, 120, monitor);
            if (result != null && result.decompileCompleted()) {
                println(result.getDecompiledFunction().getC());
            }
            else {
                println("DECOMPILE_FAILED "
                    + (result == null ? "no result" : result.getErrorMessage()));
            }
        }
        decompiler.dispose();
    }
}
