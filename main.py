from gui import AESChaosGUI
import tkinter as tk

if __name__ == "__main__":
    root = tk.Tk()
    app = AESChaosGUI(root)
    
    # Set icon if available (optional)
    # root.iconbitmap('icon.ico')
    
    root.mainloop()
